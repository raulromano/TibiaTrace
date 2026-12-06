#include "recorder/Recorder.hpp"

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <spdlog/spdlog.h>

#include "utils/Constants.hpp"

namespace fs = std::filesystem;

namespace ttrace::recorder {

namespace {

std::string nowTimestampFilename() {
	// Formato: AAAAMMDD_HHMMSS
	std::time_t t = std::time(nullptr);
	std::tm tm{};
#ifdef _WIN32
	localtime_s(&tm, &t);
#else
	localtime_r(&t, &tm);
#endif
	char buf[32];
	std::strftime(buf, sizeof(buf), "%Y%m%d_%H%M%S", &tm);
	return std::string(buf);
}

// Remove caracteres invalidos para nomes de arquivo (Windows/Linux)
std::string sanitizeFilename(const std::string& input) {
	std::string result;
	result.reserve(input.size());
	for (char c : input) {
		if (c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
			result += '_';
		} else if (c == ' ') {
			result += '_';
		} else {
			result += c;
		}
	}
	return result;
}

}  // namespace

SessionRecorder::SessionRecorder(const std::string& outDir, const std::string& clientVersion,
                                 const std::string& loginUrl, int gameProxyPort) {
	m_ok = openNewFile(outDir, clientVersion, loginUrl, gameProxyPort);
	if (m_ok) {
		m_flusher = std::thread([this] { flusherLoop(); });
	}
}

SessionRecorder::~SessionRecorder() {
	// Para a thread de flush antes de fechar o arquivo
	{
		std::lock_guard lock(m_mutex);
		m_stopFlusher = true;
	}
	m_flushCv.notify_all();
	if (m_flusher.joinable()) {
		m_flusher.join();
	}

	std::lock_guard lock(m_mutex);
	if (m_out.is_open()) {
		flushLocked();
		m_out.close();
	}
}

void SessionRecorder::flusherLoop() {
	const auto interval = std::chrono::milliseconds(ttrace::utils::constants::RECORDER_FLUSH_INTERVAL_MS);
	std::unique_lock lock(m_mutex);
	while (!m_stopFlusher) {
		// Acorda a cada intervalo (ou quando pedirem parada) e descarrega o que estiver pendente
		m_flushCv.wait_for(lock, interval, [this] { return m_stopFlusher; });
		if (m_unflushedFrames > 0) {
			flushLocked();
		}
	}
}

void SessionRecorder::flushLocked() {
	if (m_out.is_open()) {
		m_out.flush();
	}
	m_unflushedFrames = 0;
}

void SessionRecorder::flush() {
	std::lock_guard lock(m_mutex);
	flushLocked();
}

std::string SessionRecorder::filePath() const {
	std::lock_guard lock(m_mutex);
	return m_filePath;
}

bool SessionRecorder::openNewFile(const std::string& outDir, const std::string& clientVersion,
                                  const std::string& loginUrl, int gameProxyPort) {
	std::error_code ec;
	fs::create_directories(outDir, ec);

	m_outDir = outDir;
	m_timestamp = nowTimestampFilename();
	const std::string fname = outDir + "/" + m_timestamp + ".oxr";
	m_filePath = fname;
	spdlog::info("[SessionRecorder] Criando arquivo de gravacao: {}", fname);

	m_out.open(fname, std::ios::binary);
	if (!m_out) {
		spdlog::error("[SessionRecorder] Falha ao criar arquivo: {}", fname);
		return false;
	}

	spdlog::info("[SessionRecorder] Arquivo criado com sucesso. Escrevendo header...");
	writeHeader(clientVersion, loginUrl, gameProxyPort);
	m_out.flush();  // Header vai para o disco na hora: o arquivo ja nasce valido
	spdlog::info("[SessionRecorder] Header escrito. Pronto para gravar frames.");
	return true;
}

void SessionRecorder::writeHeader(const std::string& clientVersion, const std::string& loginUrl, int gameProxyPort) {
	// Formato de cabecalho simplificado (versao 2 - somente pacotes descriptografados):
	// [4] "OXR1"
	// [2] layout=0x0002 (versao 2: dados descriptografados, sem chaves XTEA)
	// [2] reservado
	// [2] gamePort
	// [2] len(clientVersion) + bytes
	// [2] len(loginUrl) + bytes
	// NOTA: Chaves XTEA nao sao salvas - pacotes ja estao descriptografados antes da gravacao
	const char magic[4] = {'O', 'X', 'R', '1'};
	uint16_t layout = 2;  // Versao 2: pacotes descriptografados
	uint16_t reserved = 0;

	uint16_t portNumber = static_cast<uint16_t>(gameProxyPort);

	uint16_t versionLength = static_cast<uint16_t>(clientVersion.size());
	uint16_t urlLength = static_cast<uint16_t>(loginUrl.size());

	m_out.write(magic, 4);
	m_out.write(reinterpret_cast<const char*>(&layout), sizeof(layout));
	m_out.write(reinterpret_cast<const char*>(&reserved), sizeof(reserved));
	m_out.write(reinterpret_cast<const char*>(&portNumber), sizeof(portNumber));

	m_out.write(reinterpret_cast<const char*>(&versionLength), sizeof(versionLength));
	m_out.write(clientVersion.data(), versionLength);

	m_out.write(reinterpret_cast<const char*>(&urlLength), sizeof(urlLength));
	m_out.write(loginUrl.data(), urlLength);
}

void SessionRecorder::writeFrame(Dir direction, const uint8_t* data, size_t len) {
	std::lock_guard lock(m_mutex);
	if (!m_out) {
		spdlog::error("[SessionRecorder] Tentativa de gravar frame mas arquivo não está aberto!");
		return;
	}

	// Quadro:
	// [1] direcao (0 ClienteParaServidor, 1 ServidorParaCliente)
	// [8] timestamp_rel_ms (uint64)
	// [4] tamanho_payload (uint32)
	// [tamanho_payload] bytes
	const auto now = std::chrono::steady_clock::now();
	const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now - m_t0).count();
	uint8_t directionByte = (direction == Dir::ClientToServer) ? 0u : 1u;
	uint64_t timestampMs = static_cast<uint64_t>(milliseconds);
	uint32_t payloadLength = static_cast<uint32_t>(len);

	m_out.write(reinterpret_cast<const char*>(&directionByte), sizeof(directionByte));
	m_out.write(reinterpret_cast<const char*>(&timestampMs), sizeof(timestampMs));
	m_out.write(reinterpret_cast<const char*>(&payloadLength), sizeof(payloadLength));
	if (len)
		m_out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));

	// Flush em lote: a cada N quadros aqui, e a thread de fundo cobre o limite de tempo
	if (++m_unflushedFrames >= ttrace::utils::constants::RECORDER_FLUSH_EVERY_FRAMES) {
		flushLocked();
	}

	if (!spdlog::should_log(spdlog::level::debug)) {
		return;
	}

	// Log detalhado para debug
	const char* dirStr = (direction == Dir::ClientToServer) ? "CLIENT->SERVER" : "SERVER->CLIENT";

	// Mostra primeiros bytes do pacote
	std::string hexPreview;
	const size_t previewSize = std::min(len, size_t(16));
	for (size_t i = 0; i < previewSize; ++i) {
		char buf[8];
		snprintf(buf, sizeof(buf), "%02X ", data[i]);
		hexPreview += buf;
	}

	spdlog::debug("[SessionRecorder] Frame gravado: {} - {} bytes (opcode: {:#04x}) | Dados: {}{}", dirStr, len,
	              (len > 0) ? static_cast<int>(data[0]) : 0, hexPreview, (len > previewSize) ? "..." : "");
}

void SessionRecorder::renameFile(const std::string& characterName, const std::string& worldName) {
	std::lock_guard lock(m_mutex);
	if (m_filePath.empty()) {
		spdlog::warn("[SessionRecorder] renameFile chamado mas m_filePath esta vazio.");
		return;
	}

	// Sanitiza os nomes para uso em arquivo
	const std::string safeCharName = sanitizeFilename(characterName);
	const std::string safeWorldName = sanitizeFilename(worldName);

	// Novo formato: YYYYMMDD_HHMMSS_characterName_worldName.oxr
	// Usa m_timestamp (fixo) para evitar acumulação em chamadas repetidas
	std::string newStem = m_timestamp;
	if (!safeCharName.empty()) {
		newStem += "_" + safeCharName;
	}
	if (!safeWorldName.empty()) {
		newStem += "_" + safeWorldName;
	}

	const std::string newPath = m_outDir + "/" + newStem + ".oxr";

	if (newPath == m_filePath) {
		spdlog::debug("[SessionRecorder] renameFile: nomes iguais, nada a fazer.");
		return;
	}

	// Fecha o arquivo atual, renomeia, e reabre
	flushLocked();
	m_out.close();

	std::error_code ec;
	fs::rename(m_filePath, newPath, ec);
	if (ec) {
		spdlog::error("[SessionRecorder] Falha ao renomear '{}' -> '{}': {}", m_filePath, newPath, ec.message());
		// Tenta reabrir o arquivo original
		m_out.open(m_filePath, std::ios::binary | std::ios::app);
		return;
	}

	spdlog::info("[SessionRecorder] Arquivo renomeado: {} -> {}", m_filePath, newPath);
	m_filePath = newPath;

	// Reabre o arquivo renomeado para continuar gravando
	m_out.open(m_filePath, std::ios::binary | std::ios::app);
	if (!m_out) {
		spdlog::error("[SessionRecorder] Falha ao reabrir arquivo renomeado: {}", m_filePath);
		m_ok = false;
	}
}

}  // namespace ttrace::recorder

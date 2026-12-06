#pragma once

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

namespace ttrace::recorder {

class SessionRecorder {
public:
	enum class Dir { ClientToServer = 0, ServerToClient = 1 };

	// Construtor usado pelo main (4 args)
	SessionRecorder(const std::string& outDir, const std::string& clientVersion, const std::string& loginUrl,
	                int gameProxyPort);

	~SessionRecorder();

	SessionRecorder(const SessionRecorder&) = delete;
	SessionRecorder& operator=(const SessionRecorder&) = delete;

	bool ok() const { return m_ok; }

	void setGameProxyPort(int p) { m_gamePort = p; }

	// Usado pelo TcpProxy para gravar pacotes DESCRIPTOGRAFADOS
	void writeFrame(Dir d, const uint8_t* data, size_t len);

	// Envia ao sistema operacional tudo o que estiver no buffer (chamado no encerramento)
	void flush();

	// Caminho atual do arquivo .oxr
	std::string filePath() const;

	// Renomeia o arquivo .oxr para incluir characterName e worldName
	// Formato: YYYYMMDD_HHMMSS_characterName_worldName.oxr
	void renameFile(const std::string& characterName, const std::string& worldName);

private:
	bool openNewFile(const std::string& outDir, const std::string& clientVersion, const std::string& loginUrl,
	                 int gameProxyPort);

	void writeHeader(const std::string& clientVersion, const std::string& loginUrl, int gameProxyPort);

	// Precisa de m_mutex travado
	void flushLocked();

	void flusherLoop();

private:
	mutable std::mutex m_mutex;
	std::condition_variable m_flushCv;
	bool m_stopFlusher = false;

	std::ofstream m_out;
	bool m_ok = false;
	std::string m_filePath;   // Caminho atual do arquivo .oxr (para renomear)
	std::string m_outDir;     // Diretório de saída (para construir novo caminho)
	std::string m_timestamp;  // Timestamp original (YYYYMMDD_HHMMSS) para evitar acumulação no rename

	std::chrono::steady_clock::time_point m_t0 = std::chrono::steady_clock::now();
	int m_gamePort = 0;

	// Quadros escritos desde o ultimo flush
	uint32_t m_unflushedFrames = 0;

	// Thread que garante flush periodico mesmo sem trafego (std::thread em vez de
	// std::jthread porque a libc++ da Apple ainda trata jthread como experimental)
	std::thread m_flusher;
};

}  // namespace ttrace::recorder

#pragma once

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>
#include <vector>

#include "TrackerData.hpp"
#include "WatchPlayer.hpp"

namespace ttrace::web {

// ============================================================================
// Estruturas de dados para a interface Web
// ============================================================================

/// Informacoes de item para o painel de detalhes do dashboard web
struct CapturedItemInfo {
	uint16_t itemId = 0;
	std::string name;
	bool isContainer = false;
	bool isStackable = false;
	uint8_t count = 0;
};

/// Informacoes de outfit para o painel de detalhes do dashboard web
struct CapturedOutfitInfo {
	uint16_t lookType = 0;
	uint8_t head = 0, body = 0, legs = 0, feet = 0, addons = 0;
	uint16_t mount = 0;
};

/// Representa um pacote capturado para o dashboard web
struct PacketInfo {
	uint64_t id = 0;
	uint64_t messageId = 0;  // Agrupa pacotes da mesma mensagem de rede
	std::string timestamp;   // "HH:MM:SS.mmm"
	std::string direction;   // "client" ou "server"
	uint8_t opcode = 0;
	std::string opcodeName;
	size_t size = 0;
	std::string hexDump;                      // Primeiros N bytes em hex
	std::string summary;                      // Resumo legivel por humanos
	std::vector<CapturedItemInfo> items;      // Itens parseados neste pacote
	std::vector<CapturedOutfitInfo> outfits;  // Outfits parseados neste pacote
};

/// Representa o status atual do sniffer
struct SnifferStatus {
	bool running = false;
	bool setupRequired = true;  // true ate o sniffer ser iniciado via /api/start
	std::string characterName;
	std::string worldName;
	std::string clientVersion;
	uint64_t packetsCaptured = 0;
	uint64_t clientPackets = 0;
	uint64_t serverPackets = 0;
	uint64_t bytesTransferred = 0;
	std::string startTime;
};

// ============================================================================
// Estado de execucao de ferramentas (para Extractor, Assets Info, Proto Extractor)
// ============================================================================

/// Estado de uma execucao de ferramenta em segundo plano
enum class ToolState { Idle, Running };

/// Rastreia qual ferramenta esta em execucao no momento
struct ToolRunStatus {
	ToolState state = ToolState::Idle;
	std::string toolName;
};

// ============================================================================
// WebServer - Servidor HTTP embutido com SSE para streaming de pacotes em tempo real
//
// Arquitetura:
//   - Usa o mesmo asio::io_context do sniffer (sem threads extras)
//   - Serve arquivos estaticos de um diretorio web root configuravel
//   - Endpoints de API REST para status/estatisticas/pacotes/ferramentas
//   - Server-Sent Events (SSE) para streaming de pacotes em tempo real
//
// Endpoints:
//   GET  /                       -> Serve index.html (dashboard)
//   GET  /api/status             -> JSON: status atual do sniffer
//   GET  /api/packets            -> JSON: pacotes recentes (com ?limit=N&offset=M)
//   GET  /api/events             -> SSE: stream de pacotes em tempo real
//   POST /api/start              -> Iniciar sniffer
//   POST /api/tool/{name}/run    -> Iniciar uma ferramenta (extractor, assets_info, proto_extractor)
//   POST /api/shutdown           -> Encerra o TibiaTrace (dispara SIGTERM)
//   GET  /api/tool/status        -> JSON: status atual de execucao da ferramenta
//   GET  /*                      -> Serve arquivos estaticos do webRoot
// ============================================================================

class WebServer {
public:
	/// Cria o servidor web
	/// @param io      io_context compartilhado (mesmo do sniffer)
	/// @param port    Porta para escutar (padrao: 8080)
	/// @param webRoot Caminho para o diretorio de arquivos do frontend
	WebServer(asio::io_context& io, uint16_t port = 8080, const std::string& webRoot = "frontend");

	/// Tipo de callback para iniciar o sniffer pela GUI.
	/// Recebe loginUrl, tibiaDir, rsaKeyType, rsaCustomModulus, serverType, rsaPrivateKeyPath (caminho de um PEM, pode
	/// ser vazio), xteaDelta (hex, vazio = padrao) e loginListenAll (proxy de login em todas as interfaces em vez de
	/// so 127.0.0.1), retorna string vazia em caso de sucesso ou mensagem de erro.
	using StartCallback = std::function<std::string(
	    const std::string& loginUrl, const std::string& tibiaDir, int rsaKeyType, const std::string& rsaCustomModulus,
	    const std::string& serverType, const std::string& rsaPrivateKeyPath, const std::string& xteaDelta,
	    bool loginListenAll)>;

	/// Tipo de callback para execucao de ferramentas.
	/// Recebe um objeto JSON de configuracao, retorna string vazia em caso de sucesso ou mensagem de erro.
	using ToolCallback = std::function<std::string(const nlohmann::json& config)>;

	/// Tipo de callback para envio de pacotes.
	/// Recebe direction ("server" ou "client") e payload hex, retorna string vazia em caso de sucesso.
	using SendPacketCallback = std::function<std::string(const std::string& direction, const std::string& hexPayload)>;

	/// Define o callback para iniciar o sniffer quando o usuario envia a configuracao pela GUI
	void setStartCallback(StartCallback cb);

	/// Registra um callback de ferramenta (chamado por POST /api/tool/{name}/run)
	void setToolCallback(const std::string& toolName, ToolCallback cb);

	/// Define o callback para envio de pacotes (chamado por POST /api/send_packet)
	void setSendPacketCallback(SendPacketCallback cb);

	/// Inicia a aceitacao de conexoes
	void start();

	/// Para o servidor web
	void stop();

	/// Envia um novo pacote para a interface web (chamado dos callbacks do TcpProxy)
	/// Thread-safe: pode ser chamado de qualquer thread
	void pushPacket(const PacketInfo& packet);

	/// Atualiza o status do sniffer
	/// Thread-safe: pode ser chamado de qualquer thread
	void updateStatus(const SnifferStatus& status);

	/// Transmite uma linha de log do sistema via SSE (thread-safe, pode ser chamado de qualquer thread)
	void broadcastSystemLog(const std::string& level, const std::string& message);

	/// Transmite uma linha de log de ferramenta via SSE (thread-safe, pode ser chamado de threads de ferramentas)
	void broadcastToolLog(const std::string& toolName, const std::string& level, const std::string& message);

	/// Transmite uma mudanca de status de ferramenta via SSE (thread-safe)
	void broadcastToolStatus(const std::string& toolName, const std::string& state, const std::string& message,
	                         const nlohmann::json& extra = nlohmann::json::object());

	/// Marca uma ferramenta como em execucao (chamar antes de criar a thread da ferramenta)
	void setToolRunning(const std::string& toolName);

	/// Marca a execucao da ferramenta como ociosa (chamar quando a thread da ferramenta terminar)
	void setToolIdle();

	/// Processa eventos de tracker capturados durante o parsing de pacotes e agrega no estado
	void processTrackerEvents(
	    const std::vector<CapturedExpEvent>& expEvents, const std::vector<CapturedKillEvent>& killEvents,
	    const std::vector<CapturedImpactEvent>& impactEvents, const std::vector<CapturedSupplyEvent>& supplyEvents,
	    const std::vector<CapturedLootEvent>& lootEvents, const std::vector<CapturedPartyAnalyzerEvent>& partyEvents,
	    const std::vector<CapturedBestiaryEvent>& bestiaryEvents, const std::vector<CapturedPreyEvent>& preyEvents,
	    const std::vector<CapturedMarketEvent>& marketEvents);

	/// Reseta o estado dos trackers
	void resetTrackerState();

	/// Obtem a porta de escuta
	uint16_t port() const { return m_port; }

private:
	// --- Gerenciamento de conexoes ---
	void doAccept();
	void handleConnection(std::shared_ptr<asio::ip::tcp::socket> socket);

	// --- Parsing e respostas HTTP ---
	void readRequest(std::shared_ptr<asio::ip::tcp::socket> socket, std::shared_ptr<std::string> buffer);
	void routeRequest(std::shared_ptr<asio::ip::tcp::socket> socket, const std::string& method, const std::string& path,
	                  const std::string& headers, const std::string& body);
	void sendResponseAndClose(std::shared_ptr<asio::ip::tcp::socket> socket, int statusCode,
	                          const std::string& contentType, const std::string& body);

	// --- Servico de arquivos estaticos ---
	bool serveStaticFile(std::shared_ptr<asio::ip::tcp::socket> socket, const std::string& path);
	static std::string getMimeType(const std::string& path);

	// --- Handlers da API ---
	std::string buildStatusJson();
	std::string buildPacketsJson(int limit, int offset);

	// --- SSE (Server-Sent Events) ---
	struct SSEClient {
		std::shared_ptr<asio::ip::tcp::socket> socket;
		bool alive = true;
		bool writing = false;                // true enquanto um async_write esta em andamento
		std::deque<std::string> writeQueue;  // fila de mensagens pendentes
	};

	void startSSEStream(std::shared_ptr<asio::ip::tcp::socket> socket);
	void sendSSEEvent(std::shared_ptr<SSEClient> client, const std::string& event, const std::string& data);
	void drainSSEQueue(std::shared_ptr<SSEClient> client);
	void broadcastSSE(const std::string& event, const std::string& data);
	void cleanupDeadClients();

	// --- Membros ---
	asio::io_context& m_io;
	asio::ip::tcp::acceptor m_acceptor;
	uint16_t m_port;
	std::string m_webRoot;
	std::atomic<bool> m_running{false};

	// Clientes SSE
	std::vector<std::shared_ptr<SSEClient>> m_sseClients;
	std::mutex m_sseClientsMutex;

	// Historico de pacotes (limitado)
	static constexpr size_t MAX_PACKET_HISTORY = 500;
	std::deque<PacketInfo> m_packetHistory;
	std::mutex m_packetHistoryMutex;
	uint64_t m_nextPacketId = 1;

	// Status do sniffer
	SnifferStatus m_status;
	std::mutex m_statusMutex;

	// Callback de inicio (definido no main, chamado por /api/start)
	StartCallback m_startCallback;
	std::mutex m_startCallbackMutex;

	// Callbacks de ferramentas (definidos no main, chamados por /api/tool/{name}/run)
	std::map<std::string, ToolCallback> m_toolCallbacks;
	std::mutex m_toolCallbacksMutex;

	// Estado de execucao de ferramentas (apenas uma ferramenta por vez)
	ToolRunStatus m_toolRunStatus;
	std::mutex m_toolRunStatusMutex;

	// Callback de envio de pacotes (definido no main, chamado por /api/send_packet)
	SendPacketCallback m_sendPacketCallback;
	std::mutex m_sendPacketCallbackMutex;

	// Estado agregado dos trackers em tempo real
	TrackerState m_trackerState;
	std::mutex m_trackerMutex;

	// Watch/Replay player
	WatchPlayer m_watchPlayer;

	// Thread de ferramenta em execucao (joinable, uma por vez)
	std::thread m_toolThread;
	std::mutex m_toolThreadMutex;

public:
	/// Lanca uma thread de ferramenta joinable. A thread anterior deve ter terminado.
	/// Chamado pelos callbacks de ferramentas registrados no main.
	void launchToolThread(std::function<void()> fn);

	/// Espera a thread de ferramenta terminar (chamado no stop/destrutor)
	void joinToolThread();
};

}  // namespace ttrace::web

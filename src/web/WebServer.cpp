#include "WebServer.hpp"

#include <algorithm>
#include <asio/read_until.hpp>
#include <asio/streambuf.hpp>
#include <asio/write.hpp>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <sstream>

#include "protocol/TrafficStats.hpp"
#include "protocol/UnknownOpcodeStats.hpp"
#include "utils/ExecutablePath.hpp"

namespace ttrace::web {

// Servidores Tibia OT em portugues frequentemente enviam strings em Latin-1 ao
// inves de UTF-8 (acentos como 'a', 'c', 'o' etc). nlohmann::json valida UTF-8
// estrito por padrao no dump(), e qualquer byte invalido lanca uma excecao que
// se propaga pelo readServerPacket e quebra o parse do pacote inteiro. Usar
// error_handler_t::replace troca sequencias invalidas por U+FFFD silenciosamente.
inline std::string safeDump(const nlohmann::json& j) {
	return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

// ============================================================================
// Construcao
// ============================================================================

// No Windows, SO_REUSEADDR deixa outro processo escutar na MESMA porta (ex.: o wslrelay do WSL em 8090) e as
// requisicoes caem no processo errado sem erro nenhum. La o bind fica exclusivo e falha alto se a porta estiver ocupada.
#ifdef _WIN32
constexpr bool kWebReuseAddress = false;
#else
constexpr bool kWebReuseAddress = true;
#endif

WebServer::WebServer(asio::io_context& io, uint16_t port, const std::string& webRoot)
    : m_io(io),
      m_acceptor(io, asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), port), kWebReuseAddress),
      m_port(port),
      m_webRoot(webRoot) {
	m_status.setupRequired = true;

	// Configurar callback de status do WatchPlayer para broadcast via SSE
	m_watchPlayer.setStatusCallback([this](const WatchPlayer::Status& status) {
		nlohmann::json j;
		j["loaded"] = status.loaded;
		j["playing"] = status.playing;
		j["paused"] = status.paused;
		j["speed"] = status.speed;
		j["currentFrame"] = status.currentFrame;
		j["totalFrames"] = status.totalFrames;
		j["currentTimestampMs"] = status.currentTimestampMs;
		j["totalDurationMs"] = status.totalDurationMs;
		j["clientVersion"] = status.clientVersion;
		j["protocolVersion"] = status.protocolVersion;
		broadcastSSE("watch_status", safeDump(j));
	});

	// Resolve webRoot para caminho absoluto relativo a localizacao do executavel.
	// Isso garante que frontend/ seja encontrado independente do diretorio de trabalho.
	std::filesystem::path webRootPath(m_webRoot);
	if (webRootPath.is_relative()) {
		// Windows, Linux (/proc/self/exe) e macOS (_NSGetExecutablePath)
		const std::filesystem::path exeDir = ttrace::utils::executableDirectory();
		std::filesystem::path resolved = exeDir / webRootPath;
		if (std::filesystem::exists(resolved)) {
			m_webRoot = resolved.string();
			spdlog::info("[WebServer] Web root resolved to: {}", m_webRoot);
		} else {
			spdlog::warn("[WebServer] Web root not found at: {} (trying relative: {})", resolved.string(), m_webRoot);
		}
	}
}

void WebServer::start() {
	m_running = true;
	spdlog::info("[WebServer] Dashboard available at http://localhost:{}", m_port);
	doAccept();
}

void WebServer::setStartCallback(StartCallback cb) {
	std::lock_guard<std::mutex> lock(m_startCallbackMutex);
	m_startCallback = std::move(cb);
}

void WebServer::setToolCallback(const std::string& toolName, ToolCallback cb) {
	std::lock_guard<std::mutex> lock(m_toolCallbacksMutex);
	m_toolCallbacks[toolName] = std::move(cb);
}

void WebServer::setSendPacketCallback(SendPacketCallback cb) {
	std::lock_guard<std::mutex> lock(m_sendPacketCallbackMutex);
	m_sendPacketCallback = std::move(cb);
}

void WebServer::stop() {
	m_running = false;
	std::error_code ec;
	m_acceptor.close(ec);

	// Fecha todos os clientes SSE
	{
		std::lock_guard<std::mutex> lock(m_sseClientsMutex);
		for (auto& client : m_sseClients) {
			if (client->socket && client->socket->is_open()) {
				client->socket->close(ec);
			}
			client->alive = false;
		}
		m_sseClients.clear();
	}

	// Aguarda thread de ferramenta em execucao terminar
	joinToolThread();
}

void WebServer::launchToolThread(std::function<void()> fn) {
	std::lock_guard<std::mutex> lock(m_toolThreadMutex);
	// Se ja existe uma thread anterior que terminou, faz join
	if (m_toolThread.joinable()) {
		m_toolThread.join();
	}
	m_toolThread = std::thread(std::move(fn));
}

void WebServer::joinToolThread() {
	std::lock_guard<std::mutex> lock(m_toolThreadMutex);
	if (m_toolThread.joinable()) {
		m_toolThread.join();
	}
}

// ============================================================================
// Aceitacao de Conexoes
// ============================================================================

void WebServer::doAccept() {
	if (!m_running)
		return;

	auto socket = std::make_shared<asio::ip::tcp::socket>(m_io);
	m_acceptor.async_accept(*socket, [this, socket](const std::error_code& ec) {
		if (!ec && m_running) {
			handleConnection(socket);
		}
		doAccept();
	});
}

void WebServer::handleConnection(std::shared_ptr<asio::ip::tcp::socket> socket) {
	auto buffer = std::make_shared<std::string>();
	readRequest(socket, buffer);
}

// ============================================================================
// Leitura e Parsing de Requisicoes HTTP
// ============================================================================

void WebServer::readRequest(std::shared_ptr<asio::ip::tcp::socket> socket, std::shared_ptr<std::string> /*buffer*/) {
	auto buf = std::make_shared<asio::streambuf>();
	asio::async_read_until(*socket, *buf, "\r\n\r\n",
	                       [this, socket, buf](const std::error_code& ec, size_t /*bytesRead*/) {
		                       if (ec)
			                       return;

		                       // Extrai a requisicao
		                       std::istream stream(buf.get());
		                       std::string requestLine;
		                       std::getline(stream, requestLine);

		                       // Remove \r final
		                       if (!requestLine.empty() && requestLine.back() == '\r') {
			                       requestLine.pop_back();
		                       }

		                       // Parse: METHOD /path HTTP/1.1
		                       std::istringstream iss(requestLine);
		                       std::string method, path, version;
		                       iss >> method >> path >> version;

		                       // Le os headers restantes
		                       std::string headers;
		                       std::string line;
		                       while (std::getline(stream, line)) {
			                       if (line == "\r" || line.empty())
				                       break;
			                       headers += line + "\n";
		                       }

		                       if (method.empty() || path.empty())
			                       return;

		                       // Para requisicoes POST, le o corpo baseado no Content-Length
		                       if (method == "POST") {
			                       size_t contentLength = 0;

			                       // Parseia Content-Length (case-insensitive)
			                       std::istringstream hstream(headers);
			                       std::string hline;
			                       while (std::getline(hstream, hline)) {
				                       if (!hline.empty() && hline.back() == '\r')
					                       hline.pop_back();
				                       std::string lower;
				                       lower.reserve(hline.size());
				                       for (char c : hline)
					                       lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
				                       if (lower.starts_with("content-length:")) {
					                       std::string val = hline.substr(15);
					                       while (!val.empty() && val.front() == ' ')
						                       val.erase(val.begin());
					                       try {
						                       contentLength = std::stoul(val);
					                       } catch (const std::exception&) {
						                       contentLength = 0;
					                       }
					                       break;
				                       }
			                       }

			                       // Obtem quaisquer dados do corpo ja no buffer
			                       auto bodyData = std::make_shared<std::string>();
			                       size_t remaining = buf->size();
			                       if (remaining > 0) {
				                       bodyData->resize(remaining);
				                       stream.read(bodyData->data(), static_cast<std::streamsize>(remaining));
			                       }

			                       if (bodyData->size() >= contentLength) {
				                       bodyData->resize(contentLength);
				                       routeRequest(socket, method, path, headers, *bodyData);
			                       } else if (contentLength > 0) {
				                       size_t toRead = contentLength - bodyData->size();
				                       auto extraBuf = std::make_shared<std::vector<char>>(toRead);
				                       asio::async_read(*socket, asio::buffer(*extraBuf),
				                                        [this, socket, method, path, headers, bodyData,
				                                         extraBuf](const std::error_code& ec2, size_t /*bytes*/) {
					                                        if (ec2)
						                                        return;
					                                        bodyData->append(extraBuf->begin(), extraBuf->end());
					                                        routeRequest(socket, method, path, headers, *bodyData);
				                                        });
			                       } else {
				                       routeRequest(socket, method, path, headers, "");
			                       }
		                       } else {
			                       routeRequest(socket, method, path, headers, "");
		                       }
	                       });
}

// ============================================================================
// Roteamento de Requisicoes
// ============================================================================

void WebServer::routeRequest(std::shared_ptr<asio::ip::tcp::socket> socket, const std::string& method,
                             const std::string& path, const std::string& /*headers*/, const std::string& body) {
	spdlog::info("[WebServer] {} {}", method, path);

	// --- OPTIONS (CORS Preflight) ---
	if (method == "OPTIONS") {
		std::ostringstream oss;
		std::string allowedOrigin = "http://localhost:" + std::to_string(m_port);
		oss << "HTTP/1.1 204 No Content\r\n"
		    << "Access-Control-Allow-Origin: " << allowedOrigin << "\r\n"
		    << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
		    << "Access-Control-Allow-Headers: Content-Type\r\n"
		    << "Access-Control-Max-Age: 86400\r\n"
		    << "Content-Length: 0\r\n"
		    << "Connection: close\r\n"
		    << "\r\n";
		auto response = std::make_shared<std::string>(oss.str());
		asio::async_write(*socket, asio::buffer(*response),
		                  [socket, response](const std::error_code& /*ec*/, size_t /*bytes*/) {
			                  std::error_code shutdownEc;
			                  socket->shutdown(asio::ip::tcp::socket::shutdown_both, shutdownEc);
		                  });
		return;
	}

	// --- POST API Routes ---
	if (method == "POST") {
		if (path == "/api/start") {
			// Inicia o sniffer com a configuracao da GUI
			try {
				auto json = nlohmann::json::parse(body);
				std::string loginUrl = json.value("loginUrl", "");
				std::string tibiaDir = json.value("tibiaDir", "");
				int rsaKeyType = json.value("rsaKeyType", 0);
				std::string rsaCustomModulus = json.value("rsaCustomModulus", "");
				std::string serverType = json.value("serverType", "TFS");
				std::string rsaPrivateKeyPath = json.value("rsaPrivateKeyPath", "");
				std::string xteaDelta = json.value("xteaDelta", "");
				bool loginListenAll = json.value("loginListenAll", false);

				if (loginUrl.empty() || tibiaDir.empty()) {
					nlohmann::json resp;
					resp["status"] = "error";
					resp["message"] = "loginUrl e tibiaDir sao obrigatorios";
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
					return;
				}

				// Chama o callback de inicio
				std::string error;
				{
					std::lock_guard<std::mutex> lock(m_startCallbackMutex);
					if (m_startCallback) {
						error = m_startCallback(loginUrl, tibiaDir, rsaKeyType, rsaCustomModulus, serverType, rsaPrivateKeyPath,
						                        xteaDelta, loginListenAll);
					} else {
						error = "Start callback not configured";
					}
				}

				nlohmann::json resp;
				if (error.empty()) {
					resp["status"] = "ok";
					sendResponseAndClose(socket, 200, "application/json", safeDump(resp));
				} else {
					resp["status"] = "error";
					resp["message"] = error;
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
				}
			} catch (const std::exception& e) {
				nlohmann::json resp;
				resp["status"] = "error";
				resp["message"] = std::string("JSON invalido: ") + e.what();
				sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
			}
			return;
		}

		// --- POST /api/tool/{name}/run ---
		if (path.starts_with("/api/tool/") && path.ends_with("/run")) {
			// Extrai o nome da ferramenta do caminho: /api/tool/{toolName}/run
			std::string toolPath = path.substr(10);  // after "/api/tool/"
			auto slashPos = toolPath.find('/');
			std::string toolName = (slashPos != std::string::npos) ? toolPath.substr(0, slashPos) : "";

			// Valida o nome da ferramenta
			if (toolName != "extractor" && toolName != "assets_info" && toolName != "proto_extractor") {
				sendResponseAndClose(socket, 404, "application/json", R"({"status":"error","message":"Tool not found"})");
				return;
			}

			// Verifica se uma ferramenta ja esta em execucao
			{
				std::lock_guard<std::mutex> lock(m_toolRunStatusMutex);
				if (m_toolRunStatus.state == ToolState::Running) {
					nlohmann::json resp;
					resp["status"] = "error";
					resp["message"] = "Tool '" + m_toolRunStatus.toolName + "' is already running";
					sendResponseAndClose(socket, 409, "application/json", safeDump(resp));
					return;
				}
			}

			// Parseia o corpo JSON e invoca o callback
			try {
				auto json = nlohmann::json::parse(body);
				std::string error;
				{
					std::lock_guard<std::mutex> lock(m_toolCallbacksMutex);
					auto it = m_toolCallbacks.find(toolName);
					if (it != m_toolCallbacks.end()) {
						error = it->second(json);
					} else {
						error = "Tool callback not configured";
					}
				}

				nlohmann::json resp;
				if (error.empty()) {
					resp["status"] = "ok";
					sendResponseAndClose(socket, 200, "application/json", safeDump(resp));
				} else {
					resp["status"] = "error";
					resp["message"] = error;
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
				}
			} catch (const std::exception& e) {
				nlohmann::json resp;
				resp["status"] = "error";
				resp["message"] = std::string("JSON invalido: ") + e.what();
				sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
			}
			return;
		}

		// --- POST /api/send_packet ---
		if (path == "/api/send_packet") {
			try {
				auto json = nlohmann::json::parse(body);
				std::string direction = json.value("direction", "");
				std::string hexPayload = json.value("hexPayload", "");

				if (direction.empty() || hexPayload.empty()) {
					nlohmann::json resp;
					resp["status"] = "error";
					resp["message"] = "direction e hexPayload sao obrigatorios";
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
					return;
				}

				if (direction != "server" && direction != "client") {
					nlohmann::json resp;
					resp["status"] = "error";
					resp["message"] = "direction deve ser 'server' ou 'client'";
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
					return;
				}

				std::string error;
				{
					std::lock_guard<std::mutex> lock(m_sendPacketCallbackMutex);
					if (m_sendPacketCallback) {
						error = m_sendPacketCallback(direction, hexPayload);
					} else {
						error = "Packet sender not configured (sniffer not running?)";
					}
				}

				nlohmann::json resp;
				if (error.empty()) {
					resp["status"] = "ok";
					sendResponseAndClose(socket, 200, "application/json", safeDump(resp));
				} else {
					resp["status"] = "error";
					resp["message"] = error;
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
				}
			} catch (const std::exception& e) {
				nlohmann::json resp;
				resp["status"] = "error";
				resp["message"] = std::string("JSON invalido: ") + e.what();
				sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
			}
			return;
		}

		// --- POST /api/trackers/reset ---
		if (path == "/api/trackers/reset") {
			resetTrackerState();
			sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok"})");
			return;
		}

		// --- POST /api/watch/* ---
		if (path == "/api/watch/load") {
			try {
				auto json = nlohmann::json::parse(body);
				std::string oxrPath = json.value("oxrPath", "");
				if (oxrPath.empty()) {
					sendResponseAndClose(socket, 400, "application/json",
					                     R"({"status":"error","message":"oxrPath is required"})");
					return;
				}

				// Limpar historico de pacotes e trackers antes de carregar
				{
					std::lock_guard<std::mutex> lock(m_packetHistoryMutex);
					m_packetHistory.clear();
					m_nextPacketId = 1;
				}
				resetTrackerState();

				std::string error = m_watchPlayer.load(oxrPath);
				if (error.empty()) {
					auto status = m_watchPlayer.getStatus();
					nlohmann::json resp;
					resp["status"] = "ok";
					resp["loaded"] = status.loaded;
					resp["playing"] = status.playing;
					resp["paused"] = status.paused;
					resp["speed"] = status.speed;
					resp["currentFrame"] = status.currentFrame;
					resp["totalFrames"] = status.totalFrames;
					resp["currentTimestampMs"] = status.currentTimestampMs;
					resp["totalDurationMs"] = status.totalDurationMs;
					resp["clientVersion"] = status.clientVersion;
					resp["protocolVersion"] = status.protocolVersion;
					sendResponseAndClose(socket, 200, "application/json", safeDump(resp));
				} else {
					nlohmann::json resp;
					resp["status"] = "error";
					resp["message"] = error;
					sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
				}
			} catch (const std::exception& e) {
				nlohmann::json resp;
				resp["status"] = "error";
				resp["message"] = std::string("JSON invalido: ") + e.what();
				sendResponseAndClose(socket, 400, "application/json", safeDump(resp));
			}
			return;
		}

		if (path == "/api/watch/play") {
			m_watchPlayer.play();
			sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok"})");
			return;
		}

		if (path == "/api/watch/pause") {
			m_watchPlayer.pause();
			sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok"})");
			return;
		}

		if (path == "/api/watch/stop") {
			m_watchPlayer.stop();
			// Limpar historico de pacotes ao parar
			{
				std::lock_guard<std::mutex> lock(m_packetHistoryMutex);
				m_packetHistory.clear();
				m_nextPacketId = 1;
			}
			resetTrackerState();
			sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok"})");
			return;
		}

		if (path == "/api/watch/speed") {
			try {
				auto json = nlohmann::json::parse(body);
				double speed = json.value("speed", 1.0);
				m_watchPlayer.setSpeed(speed);
				sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok"})");
			} catch (...) {
				sendResponseAndClose(socket, 400, "application/json", R"({"status":"error","message":"Invalid JSON"})");
			}
			return;
		}

		if (path == "/api/watch/seek") {
			try {
				auto json = nlohmann::json::parse(body);
				size_t frame = json.value("frame", static_cast<size_t>(0));
				m_watchPlayer.seek(frame);
				sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok"})");
			} catch (...) {
				sendResponseAndClose(socket, 400, "application/json", R"({"status":"error","message":"Invalid JSON"})");
			}
			return;
		}

		// --- POST /api/shutdown ---
		// Encerra o TibiaTrace disparando SIGTERM, que aciona o shutdownFn
		// configurado no main.cpp (para o WebServer, io_context e, no Windows,
		// fecha a janela do WebView2).
		if (path == "/api/shutdown") {
			spdlog::info("Encerramento solicitado via /api/shutdown");
			sendResponseAndClose(socket, 200, "application/json", R"({"status":"ok","message":"shutting down"})");
			std::raise(SIGTERM);
			return;
		}

		spdlog::warn("[WebServer] Unhandled POST route: {}", path);
		sendResponseAndClose(socket, 404, "application/json", R"({"status":"error","message":"POST route not found"})");
		return;
	}

	// --- Rotas GET ---
	if (method != "GET") {
		sendResponseAndClose(socket, 405, "text/plain", "Method Not Allowed");
		return;
	}

	if (path == "/api/status") {
		std::string json = buildStatusJson();
		sendResponseAndClose(socket, 200, "application/json", json);
		return;
	}

	if (path.starts_with("/api/packets")) {
		// Parseia parametros de consulta: ?limit=50&offset=0
		int limit = 50;
		int offset = 0;
		auto qpos = path.find('?');
		if (qpos != std::string::npos) {
			std::string query = path.substr(qpos + 1);
			// Parsing simples de parametros de consulta
			auto findParam = [&](const std::string& name) -> std::string {
				auto pos = query.find(name + "=");
				if (pos == std::string::npos)
					return "";
				pos += name.size() + 1;
				auto end = query.find('&', pos);
				return query.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
			};
			auto limitStr = findParam("limit");
			auto offsetStr = findParam("offset");
			try {
				if (!limitStr.empty())
					limit = std::clamp(std::stoi(limitStr), 1, 500);
				if (!offsetStr.empty())
					offset = std::max(0, std::stoi(offsetStr));
			} catch (const std::exception&) {
				// Ignora parametros malformados, usa valores padrao
			}
		}
		std::string json = buildPacketsJson(limit, offset);
		sendResponseAndClose(socket, 200, "application/json", json);
		return;
	}

	if (path == "/api/tool/status") {
		std::lock_guard<std::mutex> lock(m_toolRunStatusMutex);
		nlohmann::json j;
		j["state"] = (m_toolRunStatus.state == ToolState::Running) ? "running" : "idle";
		j["toolName"] = m_toolRunStatus.toolName;
		sendResponseAndClose(socket, 200, "application/json", safeDump(j));
		return;
	}

	if (path == "/api/watch/status") {
		auto ws = m_watchPlayer.getStatus();
		nlohmann::json j;
		j["loaded"] = ws.loaded;
		j["playing"] = ws.playing;
		j["paused"] = ws.paused;
		j["speed"] = ws.speed;
		j["currentFrame"] = ws.currentFrame;
		j["totalFrames"] = ws.totalFrames;
		j["currentTimestampMs"] = ws.currentTimestampMs;
		j["totalDurationMs"] = ws.totalDurationMs;
		j["clientVersion"] = ws.clientVersion;
		j["protocolVersion"] = ws.protocolVersion;
		sendResponseAndClose(socket, 200, "application/json", safeDump(j));
		return;
	}

	if (path == "/api/trackers") {
		nlohmann::json j;
		{
			std::lock_guard<std::mutex> lock(m_trackerMutex);
			j = m_trackerState.toJson();
		}
		sendResponseAndClose(socket, 200, "application/json", safeDump(j));
		return;
	}

	if (path == "/api/events") {
		startSSEStream(socket);
		return;
	}

	// --- Rotas de Arquivos Estaticos ---

	// Raiz -> index.html
	std::string filePath = (path == "/") ? "/index.html" : path;

	if (!serveStaticFile(socket, filePath)) {
		sendResponseAndClose(socket, 404, "text/plain", "Not Found");
	}
}

// ============================================================================
// Respostas HTTP
// ============================================================================

void WebServer::sendResponseAndClose(std::shared_ptr<asio::ip::tcp::socket> socket, int statusCode,
                                     const std::string& contentType, const std::string& body) {
	std::string statusText;
	switch (statusCode) {
	case 200:
		statusText = "OK";
		break;
	case 400:
		statusText = "Bad Request";
		break;
	case 404:
		statusText = "Not Found";
		break;
	case 405:
		statusText = "Method Not Allowed";
		break;
	case 409:
		statusText = "Conflict";
		break;
	default:
		statusText = "Error";
		break;
	}

	std::string allowedOrigin = "http://localhost:" + std::to_string(m_port);
	std::ostringstream oss;
	oss << "HTTP/1.1 " << statusCode << " " << statusText << "\r\n"
	    << "Content-Type: " << contentType << "\r\n"
	    << "Content-Length: " << body.size() << "\r\n"
	    << "Access-Control-Allow-Origin: " << allowedOrigin << "\r\n"
	    << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
	    << "Access-Control-Allow-Headers: Content-Type\r\n"
	    << "Connection: close\r\n"
	    << "\r\n"
	    << body;

	auto response = std::make_shared<std::string>(oss.str());
	asio::async_write(*socket, asio::buffer(*response),
	                  [socket, response](const std::error_code& /*ec*/, size_t /*bytes*/) {
		                  std::error_code shutdownEc;
		                  socket->shutdown(asio::ip::tcp::socket::shutdown_both, shutdownEc);
	                  });
}

// ============================================================================
// Servico de Arquivos Estaticos
// ============================================================================

bool WebServer::serveStaticFile(std::shared_ptr<asio::ip::tcp::socket> socket, const std::string& path) {
	// Seguranca: previne travessia de diretorio
	// Rejeita caminhos com "..", componentes URL-encoded suspeitos, e caminhos absolutos
	if (path.find("..") != std::string::npos || path.find("%2e") != std::string::npos ||
	    path.find("%2E") != std::string::npos || path.find('\0') != std::string::npos) {
		sendResponseAndClose(socket, 403, "text/plain", "Forbidden");
		return true;
	}

	// Garante que o path comeca com '/' e remove apenas esse prefixo
	if (path.empty() || path[0] != '/') {
		sendResponseAndClose(socket, 400, "text/plain", "Bad Request");
		return true;
	}

	// Constroi caminho relativo sem a barra inicial
	std::string relativePath = path.substr(1);

	// Rejeita caminhos que parecem absolutos (ex: "C:/..." no Windows ou "/..." apos substr)
	std::filesystem::path relP(relativePath);
	if (relP.is_absolute() || relP.has_root_name()) {
		sendResponseAndClose(socket, 403, "text/plain", "Forbidden");
		return true;
	}

	std::filesystem::path filePath = std::filesystem::path(m_webRoot) / relativePath;

	std::error_code ec;
	if (!std::filesystem::exists(filePath, ec) || std::filesystem::is_directory(filePath, ec)) {
		spdlog::debug("[WebServer] Static file not found: {}", filePath.string());
		return false;
	}

	// Verificacao final: o caminho canonico deve estar dentro do webRoot canonico
	auto canonicalFile = std::filesystem::canonical(filePath, ec);
	if (ec) {
		spdlog::warn("[WebServer] Failed to canonicalize path: {}", filePath.string());
		return false;
	}
	auto canonicalRoot = std::filesystem::canonical(std::filesystem::path(m_webRoot), ec);
	if (ec) {
		spdlog::warn("[WebServer] Failed to canonicalize webRoot: {}", m_webRoot);
		return false;
	}

	// Verifica que o arquivo esta dentro do webRoot
	auto rootStr = canonicalRoot.string();
	auto fileStr = canonicalFile.string();
	if (fileStr.size() < rootStr.size() || fileStr.compare(0, rootStr.size(), rootStr) != 0) {
		spdlog::warn("[WebServer] Path traversal attempt blocked: {} escapes {}", fileStr, rootStr);
		sendResponseAndClose(socket, 403, "text/plain", "Forbidden");
		return true;
	}

	std::ifstream file(canonicalFile, std::ios::binary);
	if (!file) {
		spdlog::warn("[WebServer] Failed to open file: {}", canonicalFile.string());
		return false;
	}

	std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

	std::string mime = getMimeType(filePath.string());
	sendResponseAndClose(socket, 200, mime, content);
	return true;
}

std::string WebServer::getMimeType(const std::string& path) {
	if (path.ends_with(".html") || path.ends_with(".htm"))
		return "text/html; charset=utf-8";
	if (path.ends_with(".css"))
		return "text/css; charset=utf-8";
	if (path.ends_with(".js"))
		return "application/javascript; charset=utf-8";
	if (path.ends_with(".json"))
		return "application/json";
	if (path.ends_with(".png"))
		return "image/png";
	if (path.ends_with(".jpg") || path.ends_with(".jpeg"))
		return "image/jpeg";
	if (path.ends_with(".svg"))
		return "image/svg+xml";
	if (path.ends_with(".ico"))
		return "image/x-icon";
	return "application/octet-stream";
}

// ============================================================================
// Handlers da API
// ============================================================================

std::string WebServer::buildStatusJson() {
	std::lock_guard<std::mutex> lock(m_statusMutex);

	nlohmann::json j;
	j["running"] = m_status.running;
	j["setupRequired"] = m_status.setupRequired;
	j["characterName"] = m_status.characterName;
	j["worldName"] = m_status.worldName;
	j["clientVersion"] = m_status.clientVersion;
	// Contadores alimentados pelo proxy TCP (bytes) e pelos parsers que ele chama (pacotes)
	const auto traffic = ttrace::protocol::TrafficStats::instance().snapshot();
	j["packetsCaptured"] = traffic.totalPackets();
	j["clientPackets"] = traffic.clientPackets;
	j["serverPackets"] = traffic.serverPackets;
	j["bytesTransferred"] = traffic.totalBytes();
	j["clientBytes"] = traffic.clientBytes;
	j["serverBytes"] = traffic.serverBytes;
	j["startTime"] = m_status.startTime;

	// Opcodes que os parsers nao reconheceram, por direcao e por numero de opcode
	j["unknownOpcodes"] = ttrace::protocol::UnknownOpcodeStats::instance().toJson();

	// Adiciona contagem de clientes SSE
	{
		std::lock_guard<std::mutex> slock(m_sseClientsMutex);
		j["connectedClients"] = m_sseClients.size();
	}

	return safeDump(j);
}

/// Serializa um PacketInfo para JSON (compartilhado entre pushPacket e buildPacketsJson)
static nlohmann::json packetToJson(const PacketInfo& p) {
	nlohmann::json pj;
	pj["id"] = p.id;
	pj["messageId"] = p.messageId;
	pj["timestamp"] = p.timestamp;
	pj["direction"] = p.direction;
	pj["opcode"] = p.opcode;
	pj["opcodeName"] = p.opcodeName;
	pj["size"] = p.size;
	pj["hexDump"] = p.hexDump;
	pj["summary"] = p.summary;

	// Serializa itens capturados
	pj["items"] = nlohmann::json::array();
	for (const auto& item : p.items) {
		pj["items"].push_back({{"id", item.itemId},
		                       {"name", item.name},
		                       {"isContainer", item.isContainer},
		                       {"isStackable", item.isStackable},
		                       {"count", item.count}});
	}

	// Serializa outfits capturados
	pj["outfits"] = nlohmann::json::array();
	for (const auto& o : p.outfits) {
		pj["outfits"].push_back({{"lookType", o.lookType},
		                         {"head", o.head},
		                         {"body", o.body},
		                         {"legs", o.legs},
		                         {"feet", o.feet},
		                         {"addons", o.addons},
		                         {"mount", o.mount}});
	}

	return pj;
}

std::string WebServer::buildPacketsJson(int limit, int offset) {
	std::lock_guard<std::mutex> lock(m_packetHistoryMutex);

	nlohmann::json j = nlohmann::json::array();

	int start = static_cast<int>(m_packetHistory.size()) - offset - limit;
	if (start < 0)
		start = 0;
	int end = static_cast<int>(m_packetHistory.size()) - offset;
	if (end < 0)
		end = 0;
	if (end > static_cast<int>(m_packetHistory.size())) {
		end = static_cast<int>(m_packetHistory.size());
	}

	for (int i = start; i < end; ++i) {
		const auto& p = m_packetHistory[static_cast<size_t>(i)];
		j.push_back(packetToJson(p));
	}

	return safeDump(j);
}

// ============================================================================
// Server-Sent Events (SSE)
// ============================================================================

void WebServer::startSSEStream(std::shared_ptr<asio::ip::tcp::socket> socket) {
	// Envia headers SSE
	std::string allowedOrigin = "http://localhost:" + std::to_string(m_port);
	std::string headers = "HTTP/1.1 200 OK\r\n"
	                      "Content-Type: text/event-stream\r\n"
	                      "Cache-Control: no-cache\r\n"
	                      "Connection: keep-alive\r\n"
	                      "Access-Control-Allow-Origin: " +
	                      allowedOrigin +
	                      "\r\n"
	                      "X-Accel-Buffering: no\r\n"
	                      "\r\n";

	auto headerBuf = std::make_shared<std::string>(std::move(headers));
	auto client = std::make_shared<SSEClient>();
	client->socket = socket;
	client->alive = true;

	asio::async_write(*socket, asio::buffer(*headerBuf),
	                  [this, socket, headerBuf, client](const std::error_code& ec, size_t /*bytes*/) {
		                  if (ec) {
			                  client->alive = false;
			                  return;
		                  }

		                  // Registra o cliente SSE
		                  {
			                  std::lock_guard<std::mutex> lock(m_sseClientsMutex);
			                  m_sseClients.push_back(client);
		                  }

		                  spdlog::info("[WebServer] SSE client connected (total: {})", m_sseClients.size());

		                  // Envia evento de status inicial
		                  std::string statusJson = buildStatusJson();
		                  sendSSEEvent(client, "status", statusJson);
	                  });
}

void WebServer::sendSSEEvent(std::shared_ptr<SSEClient> client, const std::string& event, const std::string& data) {
	if (!client->alive || !client->socket || !client->socket->is_open()) {
		client->alive = false;
		return;
	}

	std::string msg = "event: " + event + "\ndata: " + data + "\n\n";

	// Enfileira a mensagem; se nao ha escrita em andamento, inicia o drain
	client->writeQueue.push_back(std::move(msg));
	if (!client->writing) {
		drainSSEQueue(client);
	}
}

void WebServer::drainSSEQueue(std::shared_ptr<SSEClient> client) {
	if (!client->alive || client->writeQueue.empty()) {
		client->writing = false;
		return;
	}

	client->writing = true;
	auto msgBuf = std::make_shared<std::string>(std::move(client->writeQueue.front()));
	client->writeQueue.pop_front();

	asio::async_write(*client->socket, asio::buffer(*msgBuf),
	                  [this, client, msgBuf](const std::error_code& ec, size_t /*bytes*/) {
		                  if (ec) {
			                  client->alive = false;
			                  client->writing = false;
			                  return;
		                  }
		                  // Continua drenando a fila
		                  drainSSEQueue(client);
	                  });
}

void WebServer::broadcastSSE(const std::string& event, const std::string& data) {
	std::lock_guard<std::mutex> lock(m_sseClientsMutex);

	for (auto& client : m_sseClients) {
		sendSSEEvent(client, event, data);
	}

	// Limpa periodicamente clientes inativos
	cleanupDeadClients();
}

void WebServer::cleanupDeadClients() {
	// Chamado com m_sseClientsMutex ja travado
	auto it = std::remove_if(m_sseClients.begin(), m_sseClients.end(),
	                         [](const std::shared_ptr<SSEClient>& c) { return !c->alive; });

	if (it != m_sseClients.end()) {
		size_t removed = std::distance(it, m_sseClients.end());
		m_sseClients.erase(it, m_sseClients.end());
		spdlog::debug("[WebServer] Cleaned up {} dead SSE clients", removed);
	}
}

// ============================================================================
// Publico: Envia dados de pacote (chamado do sniffer/TcpProxy)
// ============================================================================

void WebServer::pushPacket(const PacketInfo& packet) {
	PacketInfo p = packet;

	// Atribui ID e adiciona ao historico
	{
		std::lock_guard<std::mutex> lock(m_packetHistoryMutex);
		p.id = m_nextPacketId++;
		m_packetHistory.push_back(p);
		while (m_packetHistory.size() > MAX_PACKET_HISTORY) {
			m_packetHistory.pop_front();
		}
	}

	// Constroi JSON para transmissao SSE
	nlohmann::json pj = packetToJson(p);

	// Despacha transmissao para a thread do io_context para seguranca de thread
	auto jsonStr = std::make_shared<std::string>(safeDump(pj));
	asio::post(m_io, [this, jsonStr]() { broadcastSSE("packet", *jsonStr); });
}

void WebServer::updateStatus(const SnifferStatus& status) {
	{
		std::lock_guard<std::mutex> lock(m_statusMutex);
		m_status = status;
	}

	// Transmite atualizacao de status via SSE
	auto jsonStr = std::make_shared<std::string>(buildStatusJson());
	asio::post(m_io, [this, jsonStr]() { broadcastSSE("status", *jsonStr); });
}

// ============================================================================
// Transmissao de Log do Sistema
// ============================================================================

void WebServer::broadcastSystemLog(const std::string& level, const std::string& message) {
	nlohmann::json j;
	j["level"] = level;
	j["message"] = message;
	auto jsonStr = std::make_shared<std::string>(safeDump(j));
	asio::post(m_io, [this, jsonStr]() { broadcastSSE("system_log", *jsonStr); });
}

// ============================================================================
// Suporte a Execucao de Ferramentas
// ============================================================================

void WebServer::broadcastToolLog(const std::string& toolName, const std::string& level, const std::string& message) {
	nlohmann::json j;
	j["tool"] = toolName;
	j["level"] = level;
	j["message"] = message;
	auto jsonStr = std::make_shared<std::string>(safeDump(j));
	asio::post(m_io, [this, jsonStr]() { broadcastSSE("tool_log", *jsonStr); });
}

void WebServer::broadcastToolStatus(const std::string& toolName, const std::string& state, const std::string& message,
                                    const nlohmann::json& extra) {
	nlohmann::json j;
	j["tool"] = toolName;
	j["state"] = state;
	j["message"] = message;
	if (!extra.empty()) {
		j.merge_patch(extra);
	}
	auto jsonStr = std::make_shared<std::string>(safeDump(j));
	asio::post(m_io, [this, jsonStr]() { broadcastSSE("tool_status", *jsonStr); });
}

void WebServer::setToolRunning(const std::string& toolName) {
	std::lock_guard<std::mutex> lock(m_toolRunStatusMutex);
	m_toolRunStatus.state = ToolState::Running;
	m_toolRunStatus.toolName = toolName;
}

void WebServer::setToolIdle() {
	std::lock_guard<std::mutex> lock(m_toolRunStatusMutex);
	m_toolRunStatus.state = ToolState::Idle;
	m_toolRunStatus.toolName.clear();
}

// ============================================================================
// Tracker: agregacao e broadcast
// ============================================================================

void WebServer::processTrackerEvents(
    const std::vector<CapturedExpEvent>& expEvents, const std::vector<CapturedKillEvent>& killEvents,
    const std::vector<CapturedImpactEvent>& impactEvents, const std::vector<CapturedSupplyEvent>& supplyEvents,
    const std::vector<CapturedLootEvent>& lootEvents, const std::vector<CapturedPartyAnalyzerEvent>& partyEvents,
    const std::vector<CapturedBestiaryEvent>& bestiaryEvents, const std::vector<CapturedPreyEvent>& preyEvents,
    const std::vector<CapturedMarketEvent>& marketEvents) {
	bool changed = false;
	nlohmann::json j;

	{
		std::lock_guard<std::mutex> lock(m_trackerMutex);

		for (const auto& e : expEvents) {
			if (m_trackerState.expEventCount == 0) {
				m_trackerState.firstExpTime = std::chrono::steady_clock::now();
			}
			m_trackerState.totalRawExp += e.rawExp;
			m_trackerState.totalFinalExp += e.finalExp;
			m_trackerState.expEventCount++;
			m_trackerState.lastExpTime = std::chrono::steady_clock::now();
			changed = true;
		}

		for (const auto& k : killEvents) {
			m_trackerState.monsterKills[k.monsterName]++;
			changed = true;
		}

		for (const auto& i : impactEvents) {
			if (i.analyzerType == 1) {
				m_trackerState.totalDamageDealt += i.amount;
				m_trackerState.damageDealtEvents++;
			} else if (i.analyzerType == 2) {
				m_trackerState.totalDamageReceived += i.amount;
				m_trackerState.damageReceivedEvents++;
			}
			changed = true;
		}

		for (const auto& s : supplyEvents) {
			auto& entry = m_trackerState.suppliesUsed[s.itemId];
			entry.itemId = s.itemId;
			if (entry.name.empty())
				entry.name = s.itemName;
			entry.count++;
			changed = true;
		}

		for (const auto& l : lootEvents) {
			auto& entry = m_trackerState.itemsLooted[l.itemId];
			entry.itemId = l.itemId;
			if (entry.name.empty())
				entry.name = l.itemName;
			entry.count++;
			changed = true;
		}

		for (const auto& p : partyEvents) {
			m_trackerState.lastPartyData = p;
			m_trackerState.hasPartyData = true;
			changed = true;
		}

		for (const auto& b : bestiaryEvents) {
			auto& entry = m_trackerState.bestiaryEntries[b.raceId];
			entry.raceId = b.raceId;
			if (!b.monsterName.empty())
				entry.monsterName = b.monsterName;
			entry.killCount = b.killCount;
			entry.firstUnlock = b.firstUnlock;
			entry.secondUnlock = b.secondUnlock;
			entry.lastUnlock = b.lastUnlock;
			entry.status = b.status;
			entry.isBoss = b.isBoss;
			changed = true;
		}

		for (const auto& pr : preyEvents) {
			auto& slot = m_trackerState.preySlots[pr.slotId];
			slot.slotId = pr.slotId;
			// Se state==2 (active) e monsterName nao vazio, atualiza tudo
			if (pr.state == 2 && !pr.monsterName.empty()) {
				slot.state = pr.state;
				slot.monsterName = pr.monsterName;
				slot.bonusType = pr.bonusType;
				slot.bonusValue = pr.bonusValue;
				slot.bonusGrade = pr.bonusGrade;
			}
			// Sempre atualiza timeLeft se vier > 0
			if (pr.timeLeft > 0) {
				slot.timeLeft = pr.timeLeft;
			}
			changed = true;
		}

		for (const auto& mk : marketEvents) {
			auto& offer = m_trackerState.marketOffers[mk.itemId];
			offer.itemId = mk.itemId;
			if (!mk.itemName.empty())
				offer.itemName = mk.itemName;
			offer.buyOfferCount = mk.buyOfferCount;
			offer.sellOfferCount = mk.sellOfferCount;
			if (mk.bestBuyPrice > 0)
				offer.bestBuyPrice = mk.bestBuyPrice;
			if (mk.bestSellPrice > 0)
				offer.bestSellPrice = mk.bestSellPrice;
			changed = true;
		}

		if (changed) {
			j = m_trackerState.toJson();
		}
	}

	if (changed) {
		auto jsonStr = std::make_shared<std::string>(safeDump(j));
		asio::post(m_io, [this, jsonStr]() { broadcastSSE("tracker", *jsonStr); });
	}
}

void WebServer::resetTrackerState() {
	nlohmann::json j;
	{
		std::lock_guard<std::mutex> lock(m_trackerMutex);
		m_trackerState.reset();
		j = m_trackerState.toJson();
	}
	auto jsonStr = std::make_shared<std::string>(safeDump(j));
	asio::post(m_io, [this, jsonStr]() { broadcastSSE("tracker", *jsonStr); });
}

}  // namespace ttrace::web

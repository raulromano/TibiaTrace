#include "network/proxy/HttpLoginProxy.hpp"

#include <asio/read.hpp>
#include <asio/read_until.hpp>
#include <asio/streambuf.hpp>
#include <asio/write.hpp>
#include <curl/curl.h>

#include "network/store/GameEndpointStore.hpp"
#include "utils/Redact.hpp"
#include "utils/StringUtils.hpp"

using json = nlohmann::json;

namespace {

static size_t curlWriteCallback(char* ptr, size_t size, size_t nmemb, void* userdata) {
	if (ptr == nullptr || userdata == nullptr) {
		spdlog::error("[curlWriteCallback] ptr or userdata is nullptr");
		return 0;
	}

	std::string* out = reinterpret_cast<std::string*>(userdata);
	spdlog::debug("[curlWriteCallback] Writing {} bytes to userdata.", size * nmemb);
	out->append(ptr, size * nmemb);
	return size * nmemb;
}

static bool curlPostJson(const std::string& url, const std::string& body, long& httpCode, std::string& resp,
                         std::string& err, const std::vector<std::string>& extraHeaders, bool insecureSsl) {
	httpCode = 0;
	resp.clear();
	err.clear();

	spdlog::debug("[curlPostJson] url={}, bodySize={}", url, body.size());

	CURL* curl = curl_easy_init();
	if (!curl) {
		err = "curl_easy_init failed";
		spdlog::error("[{}] {}", __FUNCTION__, err);
		return false;
	}

	struct curl_slist* headers = nullptr;
	headers = curl_slist_append(headers, "Content-Type: application/json");
	headers = curl_slist_append(headers, "Accept: application/json, */*;q=0.8");
	headers = curl_slist_append(headers, "Accept-Language: en-US,*");
	headers = curl_slist_append(headers, "Expect:");
	headers = curl_slist_append(headers, "Connection: close");

	for (const auto& h : extraHeaders) {
		headers = curl_slist_append(headers, h.c_str());
	}

	curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
	curl_easy_setopt(curl, CURLOPT_COOKIEFILE, "");
	curl_easy_setopt(curl, CURLOPT_COOKIEJAR, "");
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0");
	curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");

	if (insecureSsl) {
		curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
		curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
	}

	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);

	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curlWriteCallback);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);

	const CURLcode rc = curl_easy_perform(curl);
	if (rc != CURLE_OK) {
		err = curl_easy_strerror(rc);
		spdlog::error("[{}] {}", __FUNCTION__, err);
		curl_slist_free_all(headers);
		curl_easy_cleanup(curl);
		return false;
	}

	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	spdlog::debug("[curlPostJson] httpCode={}, respSize={}", httpCode, resp.size());

	return true;
}

static void rewriteWorldsInPlace(json& jsonLogin, int rewritePort) {
	spdlog::debug("[rewriteWorldsInPlace] entering with jsonLogin = {}",
	              ttrace::utils::redact::redactJson(jsonLogin).dump());

	auto rewriteInObject = [&](json& jsonLoginRewrite) {
		spdlog::debug("[rewriteWorldsInPlace] rewriting jsonLoginRewrite = {}",
		              ttrace::utils::redact::redactJson(jsonLoginRewrite).dump());

		auto setIf = [&](const char* k, const char* v) {
			if (jsonLoginRewrite.contains(k) && jsonLoginRewrite[k].is_string()) {
				jsonLoginRewrite[k] = v;
				spdlog::info("[rewriteWorldsInPlace] setIf: setting key = {} value = {} in jsonLoginRewrite", k, v);
			}
		};

		auto setIfPort = [&](const char* k, int v) {
			if (jsonLoginRewrite.contains(k)) {
				jsonLoginRewrite[k] = v;
				spdlog::info("[rewriteWorldsInPlace] setIfPort: setting key = {} value = {} in jsonLoginRewrite", k, v);
			}
		};

		setIf("ip", "127.0.0.1");
		setIf("host", "127.0.0.1");
		setIf("hostname", "127.0.0.1");
		setIf("address", "127.0.0.1");
		setIf("externaladdress", "127.0.0.1");
		setIf("externaladdressunprotected", "127.0.0.1");
		setIf("externaladdressprotected", "127.0.0.1");

		setIfPort("port", rewritePort);
		setIfPort("externalport", rewritePort);
		setIfPort("externalportunprotected", rewritePort);
		setIfPort("externalportprotected", rewritePort);
		setIfPort("gameport", rewritePort);
		setIfPort("game_port", rewritePort);
	};

	if (jsonLogin.is_object()) {
		bool rewroteAnyWorld = false;

		if (jsonLogin.contains("playdata") && jsonLogin["playdata"].is_object()) {
			json& jsonLoginPlaydata = jsonLogin["playdata"];
			if (jsonLoginPlaydata.contains("worlds") && jsonLoginPlaydata["worlds"].is_array()) {
				for (auto& jsonLoginWorld : jsonLoginPlaydata["worlds"]) {
					if (jsonLoginWorld.is_object()) {
						rewriteInObject(jsonLoginWorld);
						rewroteAnyWorld = true;
					}
				}
			}

			if (jsonLoginPlaydata.contains("world") && jsonLoginPlaydata["world"].is_object()) {
				rewriteInObject(jsonLoginPlaydata["world"]);
				rewroteAnyWorld = true;
			}
		}

		if (jsonLogin.contains("worlds") && jsonLogin["worlds"].is_array()) {
			for (auto& jsonLoginWorld : jsonLogin["worlds"]) {
				if (jsonLoginWorld.is_object()) {
					rewriteInObject(jsonLoginWorld);
					rewroteAnyWorld = true;
				}
			}
		}

		if (jsonLogin.contains("world") && jsonLogin["world"].is_object()) {
			rewriteInObject(jsonLogin["world"]);
			rewroteAnyWorld = true;
		}

		if (!rewroteAnyWorld) {
			rewriteInObject(jsonLogin);
		}

		spdlog::debug("[rewriteWorldsInPlace] jsonLogin after rewrite = {}",
		              ttrace::utils::redact::redactJson(jsonLogin).dump());
	}
}

static std::string makeHttpOkJson(const std::string& body) {
	// O corpo carrega sessionkey/tokens da conta: so o tamanho vai para o log.
	spdlog::info("[makeHttpOkJson] respondendo 200 com {} bytes", body.size());
	std::ostringstream oss;
	oss << "HTTP/1.1 200 OK\r\n";
	oss << "Content-Type: application/json\r\n";
	oss << "Content-Length: " << body.size() << "\r\n";
	oss << "Connection: close\r\n\r\n";
	oss << body;
	spdlog::debug("[makeHttpOkJson] corpo (redigido) = {}", ttrace::utils::redact::redactJsonText(body));
	return oss.str();
}

static std::string makeHttpBadRequest(const std::string& msg) {
	spdlog::info("[{}] msg={}", __FUNCTION__, msg);
	const std::string body = std::string("{\"error\":\"") + msg + "\"}";
	spdlog::info("[{}] generated HTTP response body={}", __FUNCTION__, body);
	std::ostringstream oss;
	oss << "HTTP/1.1 400 Bad Request\r\n";
	oss << "Content-Type: application/json\r\n";
	oss << "Content-Length: " << body.size() << "\r\n";
	oss << "Connection: close\r\n\r\n";
	oss << body;
	spdlog::debug("[{}] generated HTTP response ({} bytes)", __FUNCTION__, oss.str().size());
	return oss.str();
}

static std::string makeHttpUpstreamError(const std::string& msg) {
	const std::string body = std::string("{\"error\":\"upstream: ") + msg + "\"}";
	std::ostringstream oss;
	oss << "HTTP/1.1 502 Bad Gateway\r\n";
	oss << "Content-Type: application/json\r\n";
	oss << "Content-Length: " << body.size() << "\r\n";
	oss << "Connection: close\r\n\r\n";
	oss << body;
	spdlog::info("[{}] respondendo 502: {}", __FUNCTION__, msg);
	return oss.str();
}

}  // namespace

// ============== Sessao ==============
struct HttpLoginProxy::Session : public std::enable_shared_from_this<HttpLoginProxy::Session> {
	asio::ip::tcp::socket socket;
	asio::streambuf streamBuffer;

	std::string upstreamUrl;
	int rewritePort;
	GameEndpointStore& endpointStore;
	bool insecureSsl;

	std::string method;
	std::string path;
	std::unordered_map<std::string, std::string> reqHeaders;  // minusculo

	bool isChunked = false;
	std::string chunkPending;
	std::string bodyCollected;

	explicit Session(asio::io_context& io, const std::string& up, int rp, GameEndpointStore& st, bool insecure)
	    : socket(io), upstreamUrl(up), rewritePort(rp), endpointStore(st), insecureSsl(insecure) {}

	void start() {
		auto self = shared_from_this();
		asio::async_read_until(socket, streamBuffer, "\r\n\r\n",
		                       [self](std::error_code ec, size_t bytes) { self->onHeaders(ec, bytes); });
	}

	void onHeaders(const std::error_code& ec, size_t) {
		if (ec) {
			spdlog::error("[{}] HTTP header read error: {}", __FUNCTION__, ec.message());
			close();
			return;
		}

		std::istream requestStream(&streamBuffer);
		std::string requestLine;
		std::getline(requestStream, requestLine);
		if (!requestLine.empty() && requestLine.back() == '\r') {
			requestLine.pop_back();
		}

		std::istringstream rl(requestLine);
		std::string httpVersion;
		rl >> method >> path >> httpVersion;

		spdlog::debug("[{}] HTTP {} {} ({} bytes)", __FUNCTION__, method, path, streamBuffer.size());

		for (;;) {
			std::string line;
			std::getline(requestStream, line);
			if (!line.empty() && line.back() == '\r') {
				line.pop_back();
			}

			if (line.empty()) {
				break;
			}

			const size_t pos = line.find(':');
			if (pos == std::string::npos) {
				continue;
			}
			std::string key = line.substr(0, pos);
			std::string val = line.substr(pos + 1);
			ttrace::utils::strings::trim(key);
			ttrace::utils::strings::trim(val);
			reqHeaders[ttrace::utils::strings::toLower(key)] = val;
			spdlog::debug("[{}] HTTP header: {} = {}", __FUNCTION__, key, ttrace::utils::redact::redactHeaderValue(key, val));
		}

		if (ttrace::utils::strings::toLower(method) != "post") {
			writeAndClose(makeHttpBadRequest("only POST is supported"));
			return;
		}

		auto it = reqHeaders.find("transfer-encoding");
		if (it != reqHeaders.end()) {
			std::string v = ttrace::utils::strings::toLower(it->second);
			if (v.find("chunked") != std::string::npos) {
				isChunked = true;
			}
		}

		if (isChunked) {
			if (streamBuffer.size() > 0) {
				const size_t take = streamBuffer.size();
				std::string tmp;
				tmp.resize(take);
				requestStream.read(&tmp[0], static_cast<std::streamsize>(take));
				chunkPending.append(tmp);
				spdlog::info("[{}] chunked: appending {} bytes to pending", __FUNCTION__, take);
			}
			readChunkedNextSizeLine();
			return;
		}

		size_t contentLength = 0;

		{
			auto it2 = reqHeaders.find("content-length");
			if (it2 == reqHeaders.end()) {
				writeAndClose(makeHttpBadRequest("missing Content-Length (or chunked)"));
				return;
			}

			try {
				contentLength = static_cast<size_t>(std::stoll(it2->second));
			} catch (...) {
				writeAndClose(makeHttpBadRequest("invalid Content-Length"));
				return;
			}
		}

		std::string body;
		if (streamBuffer.size() > 0) {
			const size_t take = std::min<size_t>(streamBuffer.size(), contentLength);
			body.resize(take);
			requestStream.read(&body[0], static_cast<std::streamsize>(take));
			spdlog::debug("[{}] HTTP body read: {} bytes", __FUNCTION__, take);
		}

		if (body.size() < contentLength) {
			auto self = shared_from_this();
			const size_t remaining = contentLength - body.size();
			auto more = std::make_shared<std::string>();
			more->resize(remaining);

			asio::async_read(socket, asio::buffer(&(*more)[0], remaining),
			                 [self, body = std::move(body), more](std::error_code ec2, size_t got) mutable {
				                 if (ec2) {
					                 spdlog::error("[{}] HTTP body read error: {}", __FUNCTION__, ec2.message());
					                 self->close();
					                 return;
				                 }

				                 std::string full = body;
				                 full.append(more->data(), got);
				                 self->handleRequest(full);
			                 });
		} else {
			handleRequest(body);
		}
	}

	void drainBufToPending() {
		if (streamBuffer.size() == 0) {
			spdlog::info("[{}] stream buffer is empty, returning", __FUNCTION__);
			return;
		}
		std::istream bufferStream(&streamBuffer);
		const size_t take = streamBuffer.size();
		std::string tmp;
		tmp.resize(take);
		bufferStream.read(&tmp[0], static_cast<std::streamsize>(take));
		spdlog::info("[{}] appending {} bytes to pending", __FUNCTION__, take);
		chunkPending.append(tmp);
	}

	void readChunkedNextSizeLine() {
		for (;;) {
			auto pos = chunkPending.find("\r\n");
			if (pos != std::string::npos) {
				std::string line = chunkPending.substr(0, pos);
				spdlog::info("[{}] found line: {}", __FUNCTION__, line);
				chunkPending.erase(0, pos + 2);

				size_t sz = 0;
				try {
					sz = static_cast<size_t>(std::stoull(line, nullptr, 16));
					spdlog::info("[{}] parsed size: {}", __FUNCTION__, sz);
				} catch (...) {
					spdlog::warn("[{}] chunked: tamanho invalido: {}", __FUNCTION__, line);
					writeAndClose(makeHttpBadRequest("invalid chunk size"));
					return;
				}

				if (sz == 0) {
					spdlog::info("[{}] size == 0, finishing", __FUNCTION__);
					readChunkedFinishTrailer();
					return;
				}
				readChunkedData(sz);
				return;
			}

			auto self = shared_from_this();
			asio::async_read_until(socket, streamBuffer, "\r\n", [self](std::error_code ec, size_t) {
				if (ec) {
					spdlog::warn("[{}] chunked: erro lendo tamanho: {}", __FUNCTION__, ec.message());
					self->close();
					return;
				}
				self->drainBufToPending();
				spdlog::info("[{}] starting loop again", __FUNCTION__);
				self->readChunkedNextSizeLine();
			});
			return;
		}
	}

	void readChunkedData(size_t need) {
		const size_t ensure = need + 2;
		if (chunkPending.size() >= ensure) {
			bodyCollected.append(chunkPending.data(), need);
			chunkPending.erase(0, ensure);
			spdlog::info("[{}] already had enough data, triggering next_size_line", __FUNCTION__);
			readChunkedNextSizeLine();
			return;
		}

		auto self = shared_from_this();
		auto more = std::make_shared<std::string>();
		more->resize(ensure - chunkPending.size());
		spdlog::info("[{}] not enough data, starting async read", __FUNCTION__);
		asio::async_read(socket, asio::buffer(&(*more)[0], more->size()),
		                 [self, more, need](std::error_code ec, size_t got) {
			                 if (ec) {
				                 spdlog::warn("[{}] chunked: erro lendo dados: {}", __FUNCTION__, ec.message());
				                 self->close();
				                 return;
			                 }
			                 self->chunkPending.append(more->data(), got);
			                 spdlog::info("[{}] appended {} bytes to chunkPending", __FUNCTION__, got);
			                 self->readChunkedData(need);
		                 });
	}

	void readChunkedFinishTrailer() {
		auto pos2 = chunkPending.find("\r\n");
		if (pos2 != std::string::npos) {
			const auto oldSize = chunkPending.size();
			chunkPending.erase(0, pos2 + 2);
			spdlog::info("[{}] erased {} bytes from chunkPending (was {} bytes)", __FUNCTION__, oldSize - chunkPending.size(),
			             oldSize);
			handleRequest(bodyCollected);
			return;
		}

		auto self = shared_from_this();
		asio::async_read_until(socket, streamBuffer, "\r\n", [self](std::error_code ec, size_t) {
			if (ec) {
				spdlog::warn("[{}] chunked: erro lendo trailer: {}", __FUNCTION__, ec.message());
				self->close();
				return;
			}
			self->drainBufToPending();
			spdlog::info("[{}] called handleRequest", __FUNCTION__);
			self->handleRequest(self->bodyCollected);
		});
	}

	std::vector<std::string> buildForwardHeaders() const {
		std::vector<std::string> v;
		auto addIf = [&](const char* keyLower, const char* headerName) {
			auto it = reqHeaders.find(keyLower);
			if (it != reqHeaders.end() && !it->second.empty()) {
				v.emplace_back(std::string(headerName) + ": " + it->second);
				spdlog::info("[{}] added {} to forwarded headers", __FUNCTION__, headerName);
			} else {
				spdlog::debug("[{}] did not add {} to forwarded headers (not found or empty)", __FUNCTION__, headerName);
			}
		};

		addIf("cookie", "Cookie");
		addIf("origin", "Origin");
		addIf("referer", "Referer");

		for (const auto& kv : reqHeaders) {
			if (kv.first.rfind("x-", 0) == 0 && !kv.second.empty()) {
				v.emplace_back(kv.first + ": " + kv.second);
				spdlog::info("[{}] added custom header {} to forwarded headers", __FUNCTION__, kv.first);
			} else {
				spdlog::debug("[{}] did not add {} to forwarded headers (not custom header or empty)", __FUNCTION__, kv.first);
			}
		}
		return v;
	}

	void handleRequest(const std::string& body) {
		if (ttrace::utils::strings::toLower(path) == "/ping") {
			spdlog::info("[{}] received /ping request", __FUNCTION__);
			writeAndClose(makeHttpOkJson("{\"ok\":true}"));
			return;
		}

		auto forwardHeaders = buildForwardHeaders();
		spdlog::info("[{}] built forward headers: {}", __FUNCTION__, forwardHeaders.size());

		long code = 0;
		std::string upstreamResp, err;
		bool requestSucceeded = curlPostJson(upstreamUrl, body, code, upstreamResp, err, forwardHeaders, insecureSsl);
		if (!requestSucceeded) {
			spdlog::warn("[{}] upstream falhou: {}", __FUNCTION__, err);
			requestSucceeded = curlPostJson(upstreamUrl, body, code, upstreamResp, err, forwardHeaders, insecureSsl);
			if (!requestSucceeded) {
				spdlog::warn("[{}] upstream falhou novamente: {}", __FUNCTION__, err);
				writeAndClose(makeHttpUpstreamError(err));
				return;
			}
		}

		spdlog::info("[{}] upstream HTTP code: {}", __FUNCTION__, code);

		if (code < 200 || code >= 300) {
			spdlog::warn("[{}] upstream HTTP code fora do esperado: {}", __FUNCTION__, code);
			if (code >= 500 && code < 600) {
				requestSucceeded = curlPostJson(upstreamUrl, body, code, upstreamResp, err, forwardHeaders, insecureSsl);
			}

			if (!requestSucceeded || code < 200 || code >= 300) {
				spdlog::warn("[{}] upstream HTTP code fora do esperado novamente: {}", __FUNCTION__, code);
				writeAndClose(makeHttpUpstreamError(std::string("http ") + std::to_string(code)));
				return;
			}
		}

		if (upstreamResp.empty()) {
			spdlog::warn("[{}] upstream respondeu vazio.", __FUNCTION__);
			writeAndClose(makeHttpUpstreamError("empty response"));
			return;
		}

		try {
			json jsonLogin = json::parse(upstreamResp);

			// Verifica se o JSON contem informacoes de mundo antes de atualizar
			bool hasWorldInfo = false;
			if (jsonLogin.is_object()) {
				if (jsonLogin.contains("playdata") && jsonLogin["playdata"].is_object()) {
					const auto& playdata = jsonLogin["playdata"];
					if ((playdata.contains("worlds") && playdata["worlds"].is_array() && !playdata["worlds"].empty()) ||
					    (playdata.contains("world") && playdata["world"].is_object())) {
						hasWorldInfo = true;
					}
				}
				if (!hasWorldInfo &&
				    ((jsonLogin.contains("worlds") && jsonLogin["worlds"].is_array() && !jsonLogin["worlds"].empty()) ||
				     (jsonLogin.contains("world") && jsonLogin["world"].is_object()))) {
					hasWorldInfo = true;
				}
			}

			// 1) Atualiza o armazenamento de endpoints somente se temos informacoes de mundo
			if (hasWorldInfo) {
				int worldsFound = endpointStore.updateFromLoginJson(jsonLogin);
				if (worldsFound <= 0) {
					std::string sample = ttrace::utils::redact::redactJson(jsonLogin).dump();
					if (sample.size() > 512) {
						sample.resize(512);
					}
					spdlog::warn("[{}] Nao foi possivel extrair worlds do JSON. Amostra (redigida): {}", __FUNCTION__, sample);
				}
				// 2) Reescreve para apontar para 127.0.0.1:rewritePort
				rewriteWorldsInPlace(jsonLogin, rewritePort);
			} else {
				spdlog::debug("[{}] JSON nao contem informacoes de worlds, preservando endpoints existentes", __FUNCTION__);
			}

			const std::string out = jsonLogin.dump();
			writeAndClose(makeHttpOkJson(out));
		} catch (const std::exception& e) {
			spdlog::warn("[{}] Falha ao processar JSON: {}", __FUNCTION__, e.what());
			writeAndClose(makeHttpUpstreamError("invalid json from upstream"));
		}
	}

	void writeAndClose(std::string data) {
		auto self = shared_from_this();
		spdlog::debug("[{}] iniciando gravacao assincrona de {} bytes", __FUNCTION__, data.size());
		auto buf = std::make_shared<std::string>(std::move(data));
		asio::async_write(socket, asio::buffer(*buf), [self, buf](std::error_code ec, size_t written) {
			spdlog::debug("[{}] gravacao assincrona finalizada com codigo de erro = {}, escrito = {}", __FUNCTION__,
			              ec.message(), written);
			self->close();
		});
	}

	void close() {
		std::error_code ec;
		socket.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
		socket.close(ec);
	}
};

// ============== HttpLoginProxy ==============

HttpLoginProxy::HttpLoginProxy(asio::io_context& io, const asio::ip::tcp::endpoint& listenEp,
                               const std::string& upstreamUrl, int rewritePort, GameEndpointStore& endpointStore,
                               bool insecureSsl)
    : _io(io), _acceptor(io), _upstreamUrl(upstreamUrl), _rewritePort(rewritePort), _endpointStore(endpointStore),
      _insecureSsl(insecureSsl) {
	_acceptor.open(listenEp.protocol());
	_acceptor.set_option(asio::ip::tcp::acceptor::reuse_address(true));
	_acceptor.bind(listenEp);
	_acceptor.listen();
}

void HttpLoginProxy::start() {
	spdlog::info("Proxy HTTP iniciado e interceptando da URL: {}", _upstreamUrl);
	doAccept();
}

void HttpLoginProxy::doAccept() {
	spdlog::info("Proxy HTTP pronto para interceptar conexao.");
	auto session = std::make_shared<Session>(_io, _upstreamUrl, _rewritePort, _endpointStore, _insecureSsl);
	_acceptor.async_accept(session->socket, [this, session](std::error_code ec) {
		if (!ec) {
			spdlog::info("Proxy HTTP interceptando conexao com sucesso ...\n");
			session->start();
		} else {
			spdlog::warn("Proxy Login HTTP: falha no accept: {}.", ec.message());
		}

		spdlog::debug("Proxy Login HTTP: aceitar conexao novamente.");

		doAccept();
	});
}

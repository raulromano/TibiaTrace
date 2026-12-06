#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

#include "recorder/Recorder.hpp"
#include "utils/Constants.hpp"

namespace fs = std::filesystem;
using ttrace::recorder::SessionRecorder;

namespace {

std::vector<uint8_t> readAll(const std::string& path) {
	std::ifstream in(path, std::ios::binary);
	return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

fs::path makeTempDir(const std::string& name) {
	const auto dir = fs::temp_directory_path() / ("tibiatrace_test_" + name);
	std::error_code ec;
	fs::remove_all(dir, ec);
	fs::create_directories(dir);
	return dir;
}

// Header: "OXR1" + layout + reservado + porta + (len + versao) + (len + url)
size_t headerSize(const std::string& version, const std::string& url) {
	return 4 + 2 + 2 + 2 + 2 + version.size() + 2 + url.size();
}

}  // namespace

TEST_CASE("Recorder grava o header no disco assim que o arquivo e criado", "[recorder]") {
	const auto dir = makeTempDir("header");
	{
		SessionRecorder rec(dir.string(), "15.00", "http://127.0.0.1/login.php", 7172);
		REQUIRE(rec.ok());

		const auto bytes = readAll(rec.filePath());
		REQUIRE(bytes.size() == headerSize("15.00", "http://127.0.0.1/login.php"));
		CHECK(std::string(bytes.begin(), bytes.begin() + 4) == "OXR1");
	}
	fs::remove_all(dir);
}

TEST_CASE("Recorder descarrega quadros pendentes pelo limite de tempo, sem esperar o fechamento", "[recorder]") {
	const auto dir = makeTempDir("timer");
	{
		SessionRecorder rec(dir.string(), "15.00", "url", 7172);
		REQUIRE(rec.ok());

		const std::vector<uint8_t> payload = {0x0A, 0x01, 0x02, 0x03};
		rec.writeFrame(SessionRecorder::Dir::ServerToClient, payload.data(), payload.size());

		// Um quadro so nao atinge o limite de quadros: quem descarrega e a thread de fundo
		const auto expected = headerSize("15.00", "url") + 1 + 8 + 4 + payload.size();
		const auto deadline = std::chrono::steady_clock::now() +
		                      std::chrono::milliseconds(ttrace::utils::constants::RECORDER_FLUSH_INTERVAL_MS * 8);
		std::vector<uint8_t> bytes;
		while (std::chrono::steady_clock::now() < deadline) {
			bytes = readAll(rec.filePath());
			if (bytes.size() >= expected) {
				break;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(20));
		}

		REQUIRE(bytes.size() == expected);
		// Ultimos bytes = payload, antes dele o tamanho uint32 e a direcao 1
		CHECK(std::vector<uint8_t>(bytes.end() - 4, bytes.end()) == payload);
		CHECK(bytes[headerSize("15.00", "url")] == 1);
	}
	fs::remove_all(dir);
}

TEST_CASE("Recorder descarrega ao atingir o limite de quadros e no destrutor", "[recorder]") {
	const auto dir = makeTempDir("frames");
	std::string path;
	const uint8_t byte = 0x42;
	const size_t frameSize = 1 + 8 + 4 + 1;
	{
		SessionRecorder rec(dir.string(), "v", "u", 1);
		REQUIRE(rec.ok());
		path = rec.filePath();

		for (uint32_t i = 0; i < ttrace::utils::constants::RECORDER_FLUSH_EVERY_FRAMES; ++i) {
			rec.writeFrame(SessionRecorder::Dir::ClientToServer, &byte, 1);
		}
		const auto afterBatch = readAll(path);
		CHECK(afterBatch.size() ==
		      headerSize("v", "u") + frameSize * ttrace::utils::constants::RECORDER_FLUSH_EVERY_FRAMES);

		rec.writeFrame(SessionRecorder::Dir::ClientToServer, &byte, 1);
	}
	CHECK(readAll(path).size() ==
	      headerSize("v", "u") + frameSize * (ttrace::utils::constants::RECORDER_FLUSH_EVERY_FRAMES + 1));
	fs::remove_all(dir);
}

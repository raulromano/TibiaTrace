#pragma once

#include <array>
#include <cstdint>
#include <format>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>

// Contadores de opcodes que os parsers nao conhecem. Quando um opcode desconhecido
// aparece, o restante da mensagem e entregue ao dashboard como hex (sem tentar
// adivinhar o tamanho) e o contador daquele opcode sobe. Exposto em /api/status.
namespace ttrace::protocol {

enum class PacketDirection : uint8_t { Client = 0, Server = 1 };

class UnknownOpcodeStats {
public:
	struct Entry {
		uint64_t count = 0;
		uint64_t bytes = 0;
	};

	static UnknownOpcodeStats& instance() {
		static UnknownOpcodeStats stats;
		return stats;
	}

	void record(PacketDirection direction, uint8_t opcode, size_t bytes) {
		std::lock_guard lock(m_mutex);
		auto& entry = table(direction)[opcode];
		++entry.count;
		entry.bytes += bytes;
	}

	Entry get(PacketDirection direction, uint8_t opcode) const {
		std::lock_guard lock(m_mutex);
		return table(direction)[opcode];
	}

	uint64_t total(PacketDirection direction) const {
		std::lock_guard lock(m_mutex);
		uint64_t sum = 0;
		for (const auto& entry : table(direction)) {
			sum += entry.count;
		}
		return sum;
	}

	void reset() {
		std::lock_guard lock(m_mutex);
		m_client.fill({});
		m_server.fill({});
	}

	/// {"client": {"total": N, "opcodes": [{"opcode": 171, "hex": "0xAB", "count": 3, "bytes": 120}]}, "server": {...}}
	nlohmann::json toJson() const {
		std::lock_guard lock(m_mutex);
		nlohmann::json out;
		out["client"] = directionJson(m_client);
		out["server"] = directionJson(m_server);
		return out;
	}

private:
	using Table = std::array<Entry, 256>;

	Table& table(PacketDirection direction) { return direction == PacketDirection::Client ? m_client : m_server; }

	const Table& table(PacketDirection direction) const {
		return direction == PacketDirection::Client ? m_client : m_server;
	}

	static nlohmann::json directionJson(const Table& table) {
		nlohmann::json opcodes = nlohmann::json::array();
		uint64_t total = 0;
		for (size_t opcode = 0; opcode < table.size(); ++opcode) {
			const auto& entry = table[opcode];
			if (entry.count == 0) {
				continue;
			}
			total += entry.count;
			opcodes.push_back({{"opcode", opcode},
			                   {"hex", std::format("0x{:02X}", opcode)},
			                   {"count", entry.count},
			                   {"bytes", entry.bytes}});
		}
		return {{"total", total}, {"opcodes", opcodes}};
	}

	mutable std::mutex m_mutex;
	Table m_client{};
	Table m_server{};
};

/// Nome exibido no dashboard para um opcode desconhecido ("UNKNOWN_0xAB").
inline std::string unknownOpcodeName(uint8_t opcode) {
	return std::format("UNKNOWN_0x{:02X}", opcode);
}

}  // namespace ttrace::protocol

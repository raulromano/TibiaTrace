#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "protocol/UnknownOpcodeStats.hpp"

// Contadores de trafego da sessao, expostos em /api/status:
// - pacotes: um por pacote de jogo (opcode) despachado pelos parsers, conhecido ou nao;
// - bytes: bytes brutos que o proxy TCP leu de cada lado (cifrados, como passam na rede).
// Atomicos: o proxy e o painel rodam em threads diferentes.
namespace ttrace::protocol {

class TrafficStats {
public:
	struct Snapshot {
		uint64_t clientPackets = 0;
		uint64_t serverPackets = 0;
		uint64_t clientBytes = 0;
		uint64_t serverBytes = 0;

		uint64_t totalPackets() const { return clientPackets + serverPackets; }
		uint64_t totalBytes() const { return clientBytes + serverBytes; }
	};

	static TrafficStats& instance() {
		static TrafficStats stats;
		return stats;
	}

	void recordPacket(PacketDirection direction) {
		(direction == PacketDirection::Client ? m_clientPackets : m_serverPackets).fetch_add(1, std::memory_order_relaxed);
	}

	void recordBytes(PacketDirection direction, size_t bytes) {
		(direction == PacketDirection::Client ? m_clientBytes : m_serverBytes)
		    .fetch_add(static_cast<uint64_t>(bytes), std::memory_order_relaxed);
	}

	Snapshot snapshot() const {
		Snapshot s;
		s.clientPackets = m_clientPackets.load(std::memory_order_relaxed);
		s.serverPackets = m_serverPackets.load(std::memory_order_relaxed);
		s.clientBytes = m_clientBytes.load(std::memory_order_relaxed);
		s.serverBytes = m_serverBytes.load(std::memory_order_relaxed);
		return s;
	}

	/// Zera tudo (novo inicio do sniffer)
	void reset() {
		m_clientPackets = 0;
		m_serverPackets = 0;
		m_clientBytes = 0;
		m_serverBytes = 0;
	}

private:
	TrafficStats() = default;

	std::atomic<uint64_t> m_clientPackets{0};
	std::atomic<uint64_t> m_serverPackets{0};
	std::atomic<uint64_t> m_clientBytes{0};
	std::atomic<uint64_t> m_serverBytes{0};
};

}  // namespace ttrace::protocol

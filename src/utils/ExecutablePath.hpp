#pragma once

#include <filesystem>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <cstdint>
#include <mach-o/dyld.h>
#include <vector>
#endif

namespace ttrace::utils {

/// Pasta onde esta o executavel em execucao (Windows, Linux e macOS).
/// Se nao for possivel descobrir, devolve o diretorio de trabalho atual.
inline std::filesystem::path executableDirectory() {
	std::error_code ec;
#ifdef _WIN32
	wchar_t exePath[MAX_PATH] = {};
	const DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
	if (len > 0 && len < MAX_PATH) {
		return std::filesystem::path(exePath).parent_path();
	}
#elif defined(__APPLE__)
	uint32_t size = 0;
	_NSGetExecutablePath(nullptr, &size);  // Primeira chamada so informa o tamanho
	std::vector<char> buffer(size + 1, '\0');
	if (_NSGetExecutablePath(buffer.data(), &size) == 0) {
		const auto resolved = std::filesystem::canonical(buffer.data(), ec);
		if (!ec) {
			return resolved.parent_path();
		}
		return std::filesystem::path(buffer.data()).parent_path();
	}
#else
	const auto resolved = std::filesystem::canonical("/proc/self/exe", ec);
	if (!ec) {
		return resolved.parent_path();
	}
#endif
	return std::filesystem::current_path(ec);
}

}  // namespace ttrace::utils

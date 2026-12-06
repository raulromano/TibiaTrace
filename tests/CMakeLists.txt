find_package(Catch2 3 CONFIG REQUIRED)

# Os testes compilam diretamente os fontes das unidades testadas, sem depender
# do executável principal. Como esses fontes contam com o PCH do projeto,
# o alvo de testes usa o mesmo src/pch.hpp.
add_executable(TibiaTraceTests
  test_xtea.cpp
  test_compression.cpp
  test_rsa.cpp
  test_network_message.cpp
  test_redact.cpp
  test_recorder.cpp
  test_packet_framing.cpp
  ${CMAKE_SOURCE_DIR}/src/crypto/Xtea.cpp
  ${CMAKE_SOURCE_DIR}/src/crypto/Compression.cpp
  ${CMAKE_SOURCE_DIR}/src/crypto/Rsa.cpp
  ${CMAKE_SOURCE_DIR}/src/protocol/parsers/NetworkMessage.cpp
  ${CMAKE_SOURCE_DIR}/src/recorder/Recorder.cpp
)

target_include_directories(TibiaTraceTests
  PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/external/magic_enum
)

target_precompile_headers(TibiaTraceTests
  PRIVATE
    ${CMAKE_SOURCE_DIR}/src/pch.hpp
)

target_link_libraries(TibiaTraceTests
  PRIVATE
    Catch2::Catch2WithMain
    asio::asio
    spdlog::spdlog
    OpenSSL::Crypto
    ZLIB::ZLIB
    nlohmann_json::nlohmann_json
    Threads::Threads
)

if(WIN32)
  target_compile_definitions(TibiaTraceTests
    PRIVATE
      WINVER=0x0601
      _WIN32_WINNT=0x0601
  )
  target_link_libraries(TibiaTraceTests PRIVATE ws2_32 crypt32)
endif()

if(MSVC)
  # Mesma runtime estática do executável principal
  set_property(TARGET TibiaTraceTests
    PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

  target_compile_options(TibiaTraceTests PRIVATE
    /permissive-
    /Zc:__cplusplus
    /Zc:preprocessor
    /utf-8
    /bigobj
  )
endif()

add_test(NAME TibiaTraceTests COMMAND TibiaTraceTests)

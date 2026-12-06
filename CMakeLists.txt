cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

# Configuração automática do vcpkg toolchain
# Isso garante que vcpkg seja usado mesmo quando o IDE não passa CMAKE_TOOLCHAIN_FILE
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE AND DEFINED ENV{VCPKG_ROOT})
  set(CMAKE_TOOLCHAIN_FILE "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake"
    CACHE STRING "Vcpkg toolchain file")
  message(STATUS "Configurando vcpkg toolchain automaticamente de VCPKG_ROOT")
endif()

project(TibiaTrace VERSION 1.0.8 LANGUAGES CXX)

# Otimizações de build para compilação mais rápida
set(CMAKE_UNITY_BUILD OFF)  # Desabilitado por padrão, pode ser ativado se necessário
# Para habilitar compilação paralela máxima no MSVC
if(MSVC)
  # Usa todos os cores disponíveis para compilação paralela
  add_compile_options(/MP)
endif()

# macOS (Apple clang + libc++): partes do C++20/23 usadas no projeto, como
# <syncstream>, ainda ficam atras da biblioteca experimental em algumas versoes
# do Xcode. A flag nao muda nada onde o recurso ja e estavel.
if(APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-fexperimental-library)
  add_link_options(-fexperimental-library)
endif()

# Políticas modernas do CMake
if(POLICY CMP0091)
  cmake_policy(SET CMP0091 NEW)  # MSVC_RUNTIME_LIBRARY
endif()
if(POLICY CMP0092)
  cmake_policy(SET CMP0092 NEW)  # MSVC warning flags
endif()
if(POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)  # MSVC debug information format
endif()

# C++23 moderno
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)  # Preparado para C++ Modules no futuro

# Exportar compile_commands.json para IntelliSense
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Organização de pastas no Visual Studio
set_property(GLOBAL PROPERTY USE_FOLDERS ON)
set_property(GLOBAL PROPERTY PREDEFINED_TARGETS_FOLDER "CMake")

find_package(asio REQUIRED)
find_package(spdlog CONFIG REQUIRED)
find_package(CURL CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(tinyxml2 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)
find_package(absl CONFIG REQUIRED)
find_package(Protobuf REQUIRED)

# WebView2 embedded browser (Windows only)
if(WIN32)
  find_package(unofficial-webview2 CONFIG REQUIRED)
  find_package(WIL CONFIG REQUIRED)
endif()

# Compile protobuf files
set(PROTO_FILES
  ${CMAKE_CURRENT_SOURCE_DIR}/src/protobuf/shared.proto
  ${CMAKE_CURRENT_SOURCE_DIR}/src/protobuf/appearances.proto
  ${CMAKE_CURRENT_SOURCE_DIR}/src/protobuf/map.proto
  ${CMAKE_CURRENT_SOURCE_DIR}/src/protobuf/sounds-common.proto
  ${CMAKE_CURRENT_SOURCE_DIR}/src/protobuf/sounds.proto
  ${CMAKE_CURRENT_SOURCE_DIR}/src/protobuf/staticdata.proto
)

# Invalidate stale generated protobuf sources when the protoc version changes.
set(PROTO_GENERATED_FILES)
foreach(proto_file IN LISTS PROTO_FILES)
  get_filename_component(proto_name "${proto_file}" NAME_WE)
  list(APPEND PROTO_GENERATED_FILES
    "${CMAKE_CURRENT_BINARY_DIR}/${proto_name}.pb.cc"
    "${CMAKE_CURRENT_BINARY_DIR}/${proto_name}.pb.h"
  )
endforeach()

set(PROTOC_VERSION_STAMP "${CMAKE_CURRENT_BINARY_DIR}/.protoc-version")
execute_process(
  COMMAND "${Protobuf_PROTOC_EXECUTABLE}" --version
  OUTPUT_VARIABLE PROTOC_VERSION_OUTPUT
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET
)

if(EXISTS "${PROTOC_VERSION_STAMP}")
  file(READ "${PROTOC_VERSION_STAMP}" PROTOC_VERSION_PREVIOUS)
  string(STRIP "${PROTOC_VERSION_PREVIOUS}" PROTOC_VERSION_PREVIOUS)
endif()

if(NOT PROTOC_VERSION_PREVIOUS STREQUAL PROTOC_VERSION_OUTPUT)
  file(REMOVE ${PROTO_GENERATED_FILES})
  file(WRITE "${PROTOC_VERSION_STAMP}" "${PROTOC_VERSION_OUTPUT}\n")
endif()

protobuf_generate_cpp(PROTO_SRCS PROTO_HDRS ${PROTO_FILES})

# Suppress warnings in protobuf-generated files (they're auto-generated)
if (MSVC)
  # Keep target-wide warnings enabled, but relax known false positives coming
  # from protobuf-generated translation units.
  set_property(SOURCE ${PROTO_SRCS} APPEND PROPERTY COMPILE_OPTIONS
    "/wd4100"   # unreferenced parameter in generated dispatch glue
    "/wd26495"  # C++ Core Check: generated Impl_ members appear uninitialized
  )
endif()

# Codigo gerado pelo protoc numa biblioteca propria, compartilhada pelo executavel
# e pelos testes (os testes dos parsers precisam dos tipos de appearances/staticdata).
add_library(tibiatrace_proto STATIC ${PROTO_SRCS} ${PROTO_HDRS})
target_include_directories(tibiatrace_proto SYSTEM PUBLIC ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(tibiatrace_proto PUBLIC protobuf::libprotobuf)
if(MSVC)
  set_property(TARGET tibiatrace_proto
    PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  target_compile_options(tibiatrace_proto PRIVATE /utf-8 /bigobj)
endif()

add_executable(${PROJECT_NAME}
  src/pch.cpp
  src/pch.hpp
  src/main.cpp
  src/crypto/Xtea.cpp
  src/crypto/Rsa.cpp
  src/crypto/Compression.cpp
  src/network/proxy/HttpLoginProxy.cpp
  src/network/proxy/TcpProxy.cpp
  src/network/store/GameEndpointStore.cpp
  src/protocol/codec/SessionState.cpp
  src/protocol/parsers/NetworkMessage.cpp
  src/protocol/parsers/ClientPacketParser.cpp
  src/protocol/parsers/ServerPacketParser.cpp
  src/protocol/items/ItemDatabase.cpp
  src/protocol/items/AppearancesLoader.cpp
  src/recorder/Recorder.cpp
  src/extractor/Extractor.cpp
  src/extractor/PacketParser.cpp
  src/extractor/assets/AssetDataProvider.cpp
  src/extractor/otbm/OTBMWriter.cpp
  src/extractor/filters/ItemFilters.cpp
  src/extractor/extractors/ItemsDatabaseExtractor.cpp
  src/extractor/extractors/ItemsXmlLoader.cpp
  src/extractor/extractors/MonstersDatabaseExtractor.cpp
  src/extractor/extractors/NPCsDatabaseExtractor.cpp
  src/extractor/extractors/MonsterDataExtractor.cpp
  src/extractor/extractors/CreatureSoundMapper.cpp
  src/extractor/extractors/NPCDataExtractor.cpp
  src/extractor/extractors/QuestExtractor.cpp
  src/extractor/proto/ProtoExtractor.cpp
  src/web/WebServer.cpp
  src/web/WatchPlayer.cpp
  src/web/WebViewWindow.cpp
)

if(WIN32)
  target_sources(${PROJECT_NAME} PRIVATE resources/tibiatrace.rc)
  target_compile_definitions(${PROJECT_NAME}
    PRIVATE
      WINVER=0x0601
      _WIN32_WINNT=0x0601
  )
endif()

target_include_directories(${PROJECT_NAME}
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/external/magic_enum
)

target_include_directories(${PROJECT_NAME}
  SYSTEM PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}
)

# Configurar Precompiled Header para acelerar compilação
target_precompile_headers(${PROJECT_NAME}
  PRIVATE
    src/pch.hpp
)

if (MSVC)
  set(MSVC_EXTERNAL_INCLUDE_OPTIONS
    /external:W0
    /analyze:external-
  )

  # NOTE: /GL and /LTCG (Link-Time Code Generation) are disabled to work around
  # MSVC C1001 internal compiler error when dealing with complex template code.
  # This is a known compiler bug. If future MSVC versions fix this, you can
  # re-enable by uncommenting /GL and /LTCG below.

  # Runtime library estática
  set_property(TARGET ${PROJECT_NAME}
    PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

  # Formato moderno de debug information
  set_property(TARGET ${PROJECT_NAME}
    PROPERTY MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug,RelWithDebInfo>:EditAndContinue>")

  # Flags de compilação para Visual Studio 2026
  target_compile_options(${PROJECT_NAME} PRIVATE
    /W4                      # Nível de warning 4
    /permissive-             # Conformidade estrita com o padrão C++
    /Zc:__cplusplus          # Define __cplusplus corretamente
    /Zc:inline               # Remove funções inline não referenciadas
    /Zc:preprocessor         # Preprocessador C++11 conformante
    /Zc:throwingNew          # Assume que operator new lança exceção
    /utf-8                   # Source e execution charset UTF-8
    /diagnostics:caret       # Mostra o código do erro com indicador
    /bigobj                  # Permite arquivos objeto maiores (necessário com PCH)
    # /GL disabled - causes C1001 internal compiler error with complex templates
    $<$<CONFIG:Release>:/Gy> # Habilita function-level linking
    $<$<CONFIG:Debug>:/JMC>  # Just My Code debugging
    $<$<CONFIG:Debug>:/RTC1> # Runtime checks
    ${MSVC_EXTERNAL_INCLUDE_OPTIONS}
  )

  # Flags de linker para Visual Studio
  target_link_options(${PROJECT_NAME} PRIVATE
    # /LTCG disabled - causes C1001 internal compiler error with complex templates
    $<$<CONFIG:Release>:/OPT:REF>        # Elimina funções não usadas
    $<$<CONFIG:Release>:/OPT:ICF>        # Elimina COMDATs duplicados
    /DEBUG                                # Gera informação de debug sempre
    /INCREMENTAL:NO                       # Desabilita linking incremental
  )

  # Propriedades específicas do Visual Studio
  set_target_properties(${PROJECT_NAME} PROPERTIES
    VS_GLOBAL_RunCodeAnalysis true
    VS_GLOBAL_EnableMicrosoftCodeAnalysis true
    VS_GLOBAL_EnableClangTidyCodeAnalysis false
    VS_GLOBAL_CodeAnalysisRuleSet "NativeRecommendedRules.ruleset"
    VS_DEBUGGER_WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    FOLDER "Executables"
  )
endif()

target_link_libraries(${PROJECT_NAME}
  PRIVATE
    asio::asio
    spdlog::spdlog
    CURL::libcurl
    OpenSSL::Crypto
    ZLIB::ZLIB
    tinyxml2::tinyxml2
    nlohmann_json::nlohmann_json
    Threads::Threads
    absl::log_internal_message
    absl::log_internal_check_op
    absl::strings
    absl::str_format
    absl::str_format_internal
    absl::base
    absl::synchronization
    absl::time
    protobuf::libprotobuf
    tibiatrace_proto
)

if(WIN32)
  target_link_libraries(${PROJECT_NAME}
    PRIVATE
      ws2_32 wldap32 crypt32 normaliz secur32
      unofficial::webview2::webview2
      WIL::WIL
  )
endif()

# Copy frontend/ to build output directory so the web dashboard works
add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
    "${CMAKE_SOURCE_DIR}/frontend"
    "$<TARGET_FILE_DIR:${PROJECT_NAME}>/frontend"
  COMMENT "Copying frontend/ to output directory"
)

install(TARGETS ${PROJECT_NAME} RUNTIME DESTINATION bin)

# Testes unitários (Catch2). Desative com -DTIBIATRACE_BUILD_TESTS=OFF
option(TIBIATRACE_BUILD_TESTS "Compila os testes unitários" ON)
if(TIBIATRACE_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

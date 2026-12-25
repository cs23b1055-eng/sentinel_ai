cmake_minimum_required(VERSION 3.24)
project(SentinelAI VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SENTINEL_BUILD_GUI "Build the Qt desktop application" ON)
option(SENTINEL_BUILD_TESTS "Build tests" ON)
option(SENTINEL_SQLCIPHER "Encrypt the database with SQLCipher (key from SENTINEL_DB_KEY)" OFF)
option(SENTINEL_SANITIZE "Build with AddressSanitizer and UBSan" OFF)

if(MSVC)
  add_compile_options(/W4)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -fstack-protector-strong)
endif()
if(SENTINEL_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)

# spdlog and fmt are used header-only so the binaries carry no extra runtime libraries.
find_path(SPDLOG_INCLUDE_DIR spdlog/spdlog.h REQUIRED)
find_path(FMT_INCLUDE_DIR fmt/format.h REQUIRED)
add_library(sentinel_logging INTERFACE)
target_include_directories(sentinel_logging SYSTEM INTERFACE ${SPDLOG_INCLUDE_DIR} ${FMT_INCLUDE_DIR})
target_compile_definitions(sentinel_logging INTERFACE SPDLOG_FMT_EXTERNAL FMT_HEADER_ONLY)

# Security engine: deliberately free of any Qt dependency.
file(GLOB SENTINEL_CORE_SOURCES CONFIGURE_DEPENDS
  src/core/*.cpp src/events/*.cpp src/collectors/*.cpp src/detection/*.cpp src/ml/*.cpp
  src/intelligence/*.cpp src/database/*.cpp src/security/*.cpp src/ai/*.cpp
  src/investigation/*.cpp src/reporting/*.cpp src/platform/*.cpp)
add_library(sentinel_core STATIC ${SENTINEL_CORE_SOURCES})
target_include_directories(sentinel_core PUBLIC include)
target_link_libraries(sentinel_core
  PUBLIC nlohmann_json::nlohmann_json sentinel_logging Threads::Threads
  PRIVATE OpenSSL::Crypto)
if(SENTINEL_SQLCIPHER)
  find_path(SQLCIPHER_INCLUDE_DIR sqlcipher/sqlite3.h REQUIRED)
  find_library(SQLCIPHER_LIBRARY sqlcipher REQUIRED)
  target_include_directories(sentinel_core BEFORE PRIVATE ${SQLCIPHER_INCLUDE_DIR}/sqlcipher)
  target_link_libraries(sentinel_core PRIVATE ${SQLCIPHER_LIBRARY})
  target_compile_definitions(sentinel_core PUBLIC SENTINEL_SQLCIPHER SQLITE_HAS_CODEC)
else()
  target_link_libraries(sentinel_core PRIVATE SQLite::SQLite3)
endif()
if(WIN32)
  target_link_libraries(sentinel_core PRIVATE ws2_32 wevtapi)
endif()

add_executable(sentinel-cli src/cli/main.cpp)
target_link_libraries(sentinel-cli PRIVATE sentinel_core)

include(GNUInstallDirs)
install(TARGETS sentinel-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(SENTINEL_BUILD_GUI)
  find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Network)
  set(CMAKE_AUTOMOC ON)
  set(CMAKE_AUTORCC ON)
  file(GLOB SENTINEL_UI_SOURCES CONFIGURE_DEPENDS ui/*.cpp ui/*.hpp ui/*.qrc)
  list(REMOVE_ITEM SENTINEL_UI_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/ui/main.cpp)
  add_library(sentinel_ui STATIC ${SENTINEL_UI_SOURCES})
  target_include_directories(sentinel_ui PUBLIC ui)
  target_link_libraries(sentinel_ui PUBLIC sentinel_core Qt6::Widgets Qt6::Network)
  add_executable(sentinel ui/main.cpp)
  target_link_libraries(sentinel PRIVATE sentinel_ui)
  install(TARGETS sentinel RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(FILES packaging/sentinelai.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
endif()

if(SENTINEL_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

install(DIRECTORY config/ DESTINATION ${CMAKE_INSTALL_DATADIR}/sentinelai/config)
install(DIRECTORY data/ DESTINATION ${CMAKE_INSTALL_DATADIR}/sentinelai/data)
install(FILES README.md HOW_TO_RUN.txt LICENSE DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(DIRECTORY docs/ DESTINATION ${CMAKE_INSTALL_DOCDIR})

set(CPACK_PACKAGE_NAME "sentinelai")
set(CPACK_PACKAGE_CONTACT "SentinelAI maintainers")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "AI-assisted cybersecurity monitoring and investigation")
set(CPACK_DEBIAN_PACKAGE_DEPENDS
  "libqt6widgets6t64 (>= 6.4), libqt6network6t64 (>= 6.4), libsqlite3-0, libssl3t64, libstdc++6 (>= 13)")
if(SENTINEL_SQLCIPHER)
  string(APPEND CPACK_DEBIAN_PACKAGE_DEPENDS ", libsqlcipher1")
endif()
if(WIN32)
  set(CPACK_GENERATOR "ZIP;NSIS")
else()
  set(CPACK_GENERATOR "DEB;TGZ")
endif()
include(CPack)

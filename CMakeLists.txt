cmake_minimum_required(VERSION 3.16)

project(HoneyDew
  VERSION 2.0.0
  LANGUAGES C
  DESCRIPTION "Multi-protocol honeypot with OpenCanary configuration support"
)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(HONEYDEW_ENABLE_SSH "Build the interactive SSH honeypot (libssh)" ON)
option(HONEYDEW_REQUIRE_SSH "Fail the build when libssh is unavailable" OFF)
option(HONEYDEW_BUILD_TESTS "Enable the integration smoke test target" ON)
option(HONEYDEW_BUILD_ATTACK_EMULATOR "Build the attack emulator" ON)
option(HONEYDEW_BUILD_MCP "Build the read-only MCP audit server" ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(HONEYDEW_SOURCES
  main.c
  src/service/session.c
  src/service/dispatcher.c
  src/service/http_honeypot.c
  src/service/ssh_honeypot.c
  src/service/ftp_honeypot.c
  src/service/telnet_honeypot.c
  src/service/smtp_honeypot.c
  src/service/mysql_honeypot.c
  src/service/redis_honeypot.c
  src/service/postgresql_honeypot.c
  src/service/pop3_honeypot.c
  src/service/imap_honeypot.c
  src/service/dns_honeypot.c
  src/service/questdb_honeypot.c
  src/service/aux_honeypots.c
  src/service/udp_honeypots.c
  src/utilities/json.c
  src/utilities/config.c
  src/utilities/logger.c
  src/utilities/audit.c
  src/utilities/alerts.c
  src/utilities/guard.c
  src/utilities/platform.c
)

set(HONEYDEW_HEADERS
  include/alerts.h
  include/audit.h
  include/config.h
  include/connection.h
  include/dispatcher.h
  include/guard.h
  include/json.h
  include/logger.h
  include/platform.h
  include/session.h
  include/state.h
)

add_executable(honeydew ${HONEYDEW_SOURCES} ${HONEYDEW_HEADERS})

target_include_directories(honeydew PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(honeydew PRIVATE
  HONEYDEW_VERSION="${PROJECT_VERSION}"
)

if(MSVC)
  target_compile_options(honeydew PRIVATE /W4 /std:c11)
  target_compile_definitions(honeydew PRIVATE
    _CRT_SECURE_NO_WARNINGS
    WIN32_LEAN_AND_MEAN
    _WINSOCK_DEPRECATED_NO_WARNINGS
  )
else()
  target_compile_options(honeydew PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(UNIX AND NOT APPLE)
  target_compile_definitions(honeydew PRIVATE _GNU_SOURCE _DEFAULT_SOURCE)
endif()

# ---------------------------------------------------------------------------
# Platform libraries
# ---------------------------------------------------------------------------
if(WIN32)
  target_compile_definitions(honeydew PRIVATE _WIN32_WINNT=0x0601)
  target_link_libraries(honeydew PRIVATE ws2_32 bcrypt)
else()
  find_package(Threads REQUIRED)
  target_link_libraries(honeydew PRIVATE Threads::Threads)
endif()

# ---------------------------------------------------------------------------
# SSH support
# ---------------------------------------------------------------------------
if(HONEYDEW_ENABLE_SSH)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBSSH QUIET libssh)
  endif()

  if(NOT LIBSSH_FOUND)
    find_path(LIBSSH_INCLUDE_DIRS
      NAMES libssh/libssh.h
      PATHS
        /opt/homebrew/include
        /usr/local/include
        /usr/include
    )
    find_library(LIBSSH_LIBRARIES
      NAMES ssh
      PATHS
        /opt/homebrew/lib
        /usr/local/lib
        /usr/lib
    )
    if(LIBSSH_INCLUDE_DIRS AND LIBSSH_LIBRARIES)
      set(LIBSSH_FOUND TRUE)
    endif()
  endif()

  if(LIBSSH_FOUND)
    target_compile_definitions(honeydew PRIVATE HONEYDEW_WITH_SSH=1)
    target_include_directories(honeydew PRIVATE ${LIBSSH_INCLUDE_DIRS})
    if(LIBSSH_LIBRARY_DIRS)
      target_link_directories(honeydew PRIVATE ${LIBSSH_LIBRARY_DIRS})
    endif()
    target_link_libraries(honeydew PRIVATE ${LIBSSH_LIBRARIES})
    if(NOT MSVC)
      target_compile_options(honeydew PRIVATE -Wno-deprecated-declarations)
    endif()
    message(STATUS "HoneyDew: libssh found, interactive SSH enabled")
  elseif(HONEYDEW_REQUIRE_SSH)
    message(FATAL_ERROR
      "libssh was not found. Install libssh development headers or set "
      "HONEYDEW_ENABLE_SSH=OFF.")
  else()
    message(WARNING
      "libssh was not found. The SSH listener will run in banner-only mode.")
  endif()
else()
  message(STATUS "HoneyDew: interactive SSH disabled (banner-only listener)")
endif()


# ---------------------------------------------------------------------------
# Attack emulator (authorized self-test)
# ---------------------------------------------------------------------------
if(HONEYDEW_BUILD_ATTACK_EMULATOR)
  add_executable(attack-emulator
    tools/attack.c
    src/utilities/platform.c
    src/utilities/json.c
  )
  target_include_directories(attack-emulator PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
  )
  if(MSVC)
    target_compile_options(attack-emulator PRIVATE /W4 /std:c11)
  else()
    target_compile_options(attack-emulator PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  if(WIN32)
    target_compile_definitions(attack-emulator PRIVATE _WIN32_WINNT=0x0601)
    target_link_libraries(attack-emulator PRIVATE ws2_32 bcrypt)
  else()
    if(UNIX AND NOT APPLE)
      target_compile_definitions(attack-emulator PRIVATE _GNU_SOURCE _DEFAULT_SOURCE)
    endif()
    target_link_libraries(attack-emulator PRIVATE Threads::Threads)
  endif()
endif()


# ---------------------------------------------------------------------------
# MCP audit server (read-only)
# ---------------------------------------------------------------------------
if(HONEYDEW_BUILD_MCP)
  add_executable(honeydew-mcp
    tools/mcp_server.c
    src/utilities/platform.c
    src/utilities/json.c
  )
  target_include_directories(honeydew-mcp PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
  )
  if(MSVC)
    target_compile_options(honeydew-mcp PRIVATE /W4 /std:c11)
  else()
    target_compile_options(honeydew-mcp PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  if(WIN32)
    target_compile_definitions(honeydew-mcp PRIVATE _WIN32_WINNT=0x0601)
    target_link_libraries(honeydew-mcp PRIVATE ws2_32 bcrypt)
  else()
    if(UNIX AND NOT APPLE)
      target_compile_definitions(honeydew-mcp PRIVATE _GNU_SOURCE _DEFAULT_SOURCE)
    endif()
    target_link_libraries(honeydew-mcp PRIVATE Threads::Threads)
  endif()
  install(TARGETS honeydew-mcp RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# ---------------------------------------------------------------------------
# Install rules
# ---------------------------------------------------------------------------
include(GNUInstallDirs)

install(TARGETS honeydew
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES config/honeydew.json config/honeydew.production.json
  DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/honeydew
)

foreach(header IN LISTS HONEYDEW_HEADERS)
  install(FILES ${header} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/honeydew)
endforeach()

if(UNIX AND NOT APPLE)
  install(FILES deploy/honeydew.service
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/systemd/system
  )
endif()

# ---------------------------------------------------------------------------
# Smoke test target
# ---------------------------------------------------------------------------
if(HONEYDEW_BUILD_TESTS)
  find_package(Python3 COMPONENTS Interpreter QUIET)
  if(Python3_Interpreter_FOUND)
    add_custom_target(smoke
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke.py
              $<TARGET_FILE:honeydew>
      DEPENDS honeydew
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      COMMENT "Running HoneyDew integration smoke test"
      USES_TERMINAL
    )
  endif()
endif()

# ---------------------------------------------------------------------------
# Packaging
# ---------------------------------------------------------------------------
set(CPACK_PACKAGE_NAME "honeydew")
set(CPACK_PACKAGE_VENDOR "HoneyDew")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_GENERATOR "TGZ;ZIP")
include(CPack)

message(STATUS "HoneyDew ${PROJECT_VERSION}: build type ${CMAKE_BUILD_TYPE}")

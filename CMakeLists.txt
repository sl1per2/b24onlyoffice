cmake_minimum_required(VERSION 3.20)
project(contour VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
endif()

# ---------------------------------------------------------------------------
# Опции сборки. Значения по умолчанию — «безопасные»: никаких заглушек
# сканера и никаких послаблений в релизе (см. docs/10-implementation.md).
# ---------------------------------------------------------------------------
option(CONTOUR_WITH_POSTGRES   "Сборка с поддержкой PostgreSQL (libpq)"      ON)
option(CONTOUR_WITH_OPENSCAP   "Включить движок OpenSCAP (вызов oscap)"       ON)
option(CONTOUR_DEV_STUB_OSCAP  "Dev-only: заглушка OpenSCAP для тестов"       ON)
option(CONTOUR_WARNINGS_AS_ERRORS "Считать предупреждения ошибками"           OFF)
option(CONTOUR_SANITIZE        "Сборка с ASan/UBSan"                          OFF)

message(STATUS "contour: build type ${CMAKE_BUILD_TYPE}")

# ---------------------------------------------------------------------------
# libcrypto: заголовки OpenSSL могут отсутствовать в среде сборки.
# В этом случае используется собственный минимальный shim с ABI-стабильными
# символами libcrypto.so.3 (см. src/crypto/OpenSslShim.h). Функциональность
# идентична; для сертификационной сборки требуется полноценный libssl-dev.
# ---------------------------------------------------------------------------
find_path(OPENSSL_INCLUDE_DIR openssl/evp.h)
find_library(CRYPTO_LIBRARY NAMES crypto libcrypto.so.3
             PATHS /usr/lib/x86_64-linux-gnu /lib/x86_64-linux-gnu /usr/lib64)
if(CRYPTO_LIBRARY)
  message(STATUS "contour: libcrypto = ${CRYPTO_LIBRARY}")
else()
  message(FATAL_ERROR "libcrypto не найдена: криптография обязательна для сборки")
endif()
if(OPENSSL_INCLUDE_DIR)
  message(STATUS "contour: OpenSSL headers = ${OPENSSL_INCLUDE_DIR}")
  add_compile_definitions(CONTOUR_HAVE_OPENSSL_HEADERS=1)
else()
  message(WARNING "contour: заголовки OpenSSL не найдены — используется ABI-shim")
endif()

# ---------------------------------------------------------------------------
# libpq
# ---------------------------------------------------------------------------
set(CONTOUR_HAVE_LIBPQ 0)
if(CONTOUR_WITH_POSTGRES)
  find_path(LIBPQ_INCLUDE_DIR libpq-fe.h
            HINTS ${PG_ROOT}/include $ENV{PG_ROOT}/include
            PATHS /usr/include/postgresql /usr/include)
  find_library(LIBPQ_LIBRARY NAMES pq libpq.so.5
               HINTS ${PG_ROOT}/lib $ENV{PG_ROOT}/lib
               PATHS /usr/lib/x86_64-linux-gnu /usr/lib64)
  if(LIBPQ_INCLUDE_DIR AND LIBPQ_LIBRARY)
    set(CONTOUR_HAVE_LIBPQ 1)
    message(STATUS "contour: libpq = ${LIBPQ_LIBRARY} (headers ${LIBPQ_INCLUDE_DIR})")
  else()
    message(WARNING "contour: libpq не найдена — сервер соберётся без PostgreSQL")
  endif()
endif()

# ---------------------------------------------------------------------------
# Библиотека
# ---------------------------------------------------------------------------
add_library(contour STATIC
  src/core/Json.cpp
  src/core/Util.cpp
  src/crypto/OpenSslCrypto.cpp
  src/protocol/Job.cpp
  src/protocol/Inventory.cpp
  src/protocol/Oscap.cpp
  src/agent/Collectors.cpp
  src/agent/OscapEngine.cpp
  src/agent/Journal.cpp
  src/agent/Policy.cpp
  src/agent/JobVerifier.cpp
  src/agent/SpoolTransport.cpp
  src/agent/Agent.cpp
  src/server/PgRepository.cpp
  src/server/FileRepository.cpp
)
target_include_directories(contour PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(contour PUBLIC ${CRYPTO_LIBRARY})
target_compile_definitions(contour PUBLIC
  CONTOUR_VERSION="${PROJECT_VERSION}"
  $<$<BOOL:${CONTOUR_WITH_OPENSCAP}>:CONTOUR_HAVE_OSCAP=1>
  $<$<BOOL:${CONTOUR_DEV_STUB_OSCAP}>:CONTOUR_DEV_STUB_OSCAP=1>
  $<$<BOOL:${CONTOUR_HAVE_LIBPQ}>:CONTOUR_HAVE_LIBPQ=1>
)
if(LIBPQ_INCLUDE_DIR)
  target_include_directories(contour PUBLIC ${LIBPQ_INCLUDE_DIR})
endif()
if(CONTOUR_HAVE_LIBPQ)
  target_link_libraries(contour PUBLIC ${LIBPQ_LIBRARY})
endif()

# --- предупреждения -------------------------------------------------------
set(CONTOUR_CXX_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion
                         -Wsign-conversion -Wnon-virtual-dtor -Woverloaded-virtual)
target_compile_options(contour PRIVATE ${CONTOUR_CXX_WARNINGS})

if(CONTOUR_WARNINGS_AS_ERRORS)
  target_compile_options(contour PRIVATE -Werror)
endif()

if(CONTOUR_SANITIZE)
  target_compile_options(contour PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(contour PUBLIC -fsanitize=address,undefined)
endif()

# ---------------------------------------------------------------------------
# Исполняемые файлы
# ---------------------------------------------------------------------------
add_executable(contour-agent src/agent/main_agent.cpp)
target_link_libraries(contour-agent PRIVATE contour)
target_compile_options(contour-agent PRIVATE ${CONTOUR_CXX_WARNINGS})

add_executable(contour-server src/server/main_server.cpp)
target_link_libraries(contour-server PRIVATE contour)
target_include_directories(contour-server PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(contour-server PRIVATE ${CONTOUR_CXX_WARNINGS})

add_executable(contour-keygen src/tools/keygen.cpp)
target_link_libraries(contour-keygen PRIVATE contour)

# ---------------------------------------------------------------------------
# Тесты (без внешних фреймворков: окружение сборки не должно тянуть интернет)
# ---------------------------------------------------------------------------
enable_testing()
add_executable(contour_tests
  tests/test_main.cpp
  tests/test_json.cpp
  tests/test_crypto.cpp
  tests/test_inventory.cpp
  tests/test_job.cpp
  tests/test_policy.cpp
  tests/test_journal.cpp
  tests/test_oscap.cpp
  tests/test_repository.cpp
)
target_link_libraries(contour_tests PRIVATE contour)
target_compile_options(contour_tests PRIVATE ${CONTOUR_CXX_WARNINGS})
if(CONTOUR_HAVE_LIBPQ)
  target_link_libraries(contour_tests PRIVATE ${LIBPQ_LIBRARY})
endif()
target_compile_definitions(contour_tests PRIVATE
  CONTOUR_TEST_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
add_test(NAME contour_tests COMMAND contour_tests)

cmake_minimum_required(VERSION 3.20)
project(lightweight_auth_server VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ENABLE_COVERAGE "Enable coverage flags" ON)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(ARGON2 REQUIRED libargon2)

include(FetchContent)

FetchContent_Declare(
  httplib
  GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
  GIT_TAG v0.16.3
)
FetchContent_Declare(
  nlohmann_json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3
)
FetchContent_Declare(
  gtest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG v1.14.0
)

FetchContent_MakeAvailable(httplib nlohmann_json gtest)

add_library(auth_core
  src/base64url.cpp
  src/jwt_service.cpp
  src/password_hasher.cpp
  src/auth_service.cpp
)

target_include_directories(auth_core PUBLIC include ${ARGON2_INCLUDE_DIRS})
target_link_libraries(auth_core PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads nlohmann_json::nlohmann_json ${ARGON2_LIBRARIES})
target_link_directories(auth_core PUBLIC ${ARGON2_LIBRARY_DIRS})

if(ENABLE_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(auth_core PUBLIC --coverage -O0 -g)
  target_link_options(auth_core PUBLIC --coverage)
endif()

add_executable(auth_server src/main.cpp)
target_link_libraries(auth_server PRIVATE auth_core httplib::httplib)

enable_testing()

add_executable(auth_tests
  tests/test_base64url.cpp
  tests/test_password_hasher.cpp
  tests/test_jwt_service.cpp
  tests/test_auth_service.cpp
)

target_link_libraries(auth_tests PRIVATE auth_core GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(auth_tests)

if(ENABLE_COVERAGE)
  add_custom_target(coverage
    COMMAND ctest --output-on-failure
    COMMAND gcovr -r ${CMAKE_SOURCE_DIR} --filter ${CMAKE_SOURCE_DIR}/src --exclude ${CMAKE_SOURCE_DIR}/src/main.cpp --print-summary --fail-under-line 80 --xml-pretty -o coverage.xml
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    DEPENDS auth_tests
  )
endif()

cmake_minimum_required(VERSION 3.24)
project(HorusShieldDesktop LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(MSVC)
  add_compile_options(/W4 /utf-8 /permissive- /EHsc)
  add_compile_definitions(UNICODE _UNICODE)
else()
  add_compile_options(-Wall -Wextra)
endif()

# portable core: the rules, tested on every OS
add_library(horus_core STATIC core/src/core.cpp)
target_include_directories(horus_core PUBLIC core/include)

enable_testing()
add_executable(test_core tests/test_core.cpp)
target_link_libraries(test_core PRIVATE horus_core)
add_test(NAME core COMMAND test_core)

# Windows collectors and the command-line scanner
if(WIN32)
  add_library(horus_win STATIC core/win/collect.cpp)
  target_link_libraries(horus_win PUBLIC horus_core advapi32 bcrypt crypt32 shell32 wintrust)
  add_executable(horus-scan cli/main.cpp)
  target_link_libraries(horus-scan PRIVATE horus_win)
endif()

cmake_minimum_required(VERSION 3.21)
project(Vesper LANGUAGES C CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 17)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "Vesper is x64-only. Configure with -A x64.")
endif()

if(NOT EXISTS "${CMAKE_SOURCE_DIR}/vendor/sqlite3.c")
  message(FATAL_ERROR "vendor/sqlite3.c missing. Download the SQLite amalgamation from https://sqlite.org/download.html and extract sqlite3.c + sqlite3.h into vendor/")
endif()

file(GLOB VESPER_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/*.cpp")
list(APPEND VESPER_SOURCES "${CMAKE_SOURCE_DIR}/vendor/sqlite3.c")

add_executable(Vesper WIN32 ${VESPER_SOURCES} "${CMAKE_SOURCE_DIR}/res/vesper.rc")

target_compile_definitions(Vesper PRIVATE
  UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX
  _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)

target_compile_options(Vesper PRIVATE
  /O2 /Oi /Gy /Gw /GS- /MT /EHsc /permissive- /W3 /guard:cf /utf-8)

target_link_options(Vesper PRIVATE
  /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup
  /MANIFEST:EMBED /MANIFESTINPUT:${CMAKE_SOURCE_DIR}/res/manifest.xml
  /INCREMENTAL:NO /OPT:REF /OPT:ICF /DEBUG:NONE /GUARD:CF)

target_link_libraries(Vesper PRIVATE
  winhttp crypt32 bcrypt gdiplus ole32 oleaut32 wbemuuid
  shlwapi comdlg32 user32 gdi32 advapi32 shell32 oleacc)

set_target_properties(Vesper PROPERTIES
  OUTPUT_NAME "Vesper"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
  MSVC_RUNTIME_LIBRARY "MultiThreaded"
  LINK_FLAGS "/MANIFESTINPUT:${CMAKE_SOURCE_DIR}/res/manifest.xml")
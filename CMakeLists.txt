cmake_minimum_required (VERSION 3.28)
project ("voibe" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VOIBE_BUILD_TESTS "Build tests" ON)

if (POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)
  set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<IF:$<AND:$<C_COMPILER_ID:MSVC>,$<CXX_COMPILER_ID:MSVC>>,$<$<CONFIG:Debug,RelWithDebInfo>:EditAndContinue>,$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>>")
endif()


add_library(voibecore STATIC
    "src/Errors.cpp"
    "src/BigInt.cpp"
    "src/NumberUtils.cpp"
    "src/Rabin.cpp"
    "src/Random.cpp"
    "src/Primality.cpp"
    "src/ZNP.cpp"
    "src/KeyFiles.cpp"
    "src/AttackSession.cpp"
    "src/Console.cpp")
target_include_directories(voibecore PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")

add_executable(voibe "main.cpp")
target_link_libraries(voibe PRIVATE voibecore)


if (VOIBE_BUILD_TESTS)

    include(FetchContent)
    FetchContent_Declare(
      googletest
      GIT_REPOSITORY https://github.com/google/googletest.git
      GIT_TAG        v1.17.0
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()
    add_executable(voibetests "tests/test_voibe.cpp")
    find_package(Threads REQUIRED)
    target_link_libraries(voibetests PRIVATE voibecore gtest_main Threads::Threads)

    include(GoogleTest)
    gtest_discover_tests(voibetests)

endif()
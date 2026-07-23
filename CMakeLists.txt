cmake_minimum_required(VERSION 3.16)

project(authority-checker-rt VERSION 0.1.0 LANGUAGES CXX)

include(CTest)

add_library(authority_checker_lib
    src/checker.cpp
    src/sha256.cpp
    src/state.cpp
)
target_include_directories(authority_checker_lib
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_features(authority_checker_lib PUBLIC cxx_std_17)

if(WIN32)
    target_link_libraries(authority_checker_lib PRIVATE bcrypt)
endif()

if(MSVC)
    target_compile_options(authority_checker_lib PRIVATE /W4 /permissive-)
else()
    target_compile_options(authority_checker_lib PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(authority-checker-rt src/main.cpp)
target_link_libraries(authority-checker-rt PRIVATE authority_checker_lib)
target_compile_features(authority-checker-rt PRIVATE cxx_std_17)

if(MSVC)
    target_compile_options(authority-checker-rt PRIVATE /W4 /permissive-)
else()
    target_compile_options(authority-checker-rt PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(BUILD_TESTING)
    add_executable(checker-tests tests/test_driver.cpp)
    target_link_libraries(checker-tests PRIVATE authority_checker_lib)
    target_include_directories(checker-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(checker-tests PRIVATE cxx_std_17)

    set(CERT_FIXTURE ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/vehicle.cert)
    foreach(SCENARIO positive tamper replay version binding semantic-binding limit malformed ascii-token forbidden witness)
        add_test(NAME ${SCENARIO} COMMAND checker-tests ${SCENARIO} ${CERT_FIXTURE})
    endforeach()
    add_test(
        NAME public-path-size-max
        COMMAND checker-tests path-size-max ${CERT_FIXTURE}
    )

    add_test(
        NAME cli-replay
        COMMAND ${CMAKE_COMMAND}
            -DEXECUTABLE=$<TARGET_FILE:authority-checker-rt>
            -DFIXTURE=${CERT_FIXTURE}
            -DFIXTURE2=${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/vehicle-seq2.cert
            -DSTATE=${CMAKE_CURRENT_BINARY_DIR}/cli-replay-state.txt
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_replay.cmake
    )

    add_test(
        NAME cli-complete-read
        COMMAND ${CMAKE_COMMAND}
            -DEXECUTABLE=$<TARGET_FILE:authority-checker-rt>
            -DFIXTURE=${CERT_FIXTURE}
            -DATTACKED=${CMAKE_CURRENT_BINARY_DIR}/cli-complete-read.cert
            -DSTATE=${CMAKE_CURRENT_BINARY_DIR}/cli-complete-read-state.txt
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_complete_read.cmake
    )

    add_test(
        NAME cli-concurrent-replay
        COMMAND ${CMAKE_COMMAND}
            -DEXECUTABLE=$<TARGET_FILE:authority-checker-rt>
            -DFIXTURE=${CERT_FIXTURE}
            -DSTATE=${CMAKE_CURRENT_BINARY_DIR}/cli-concurrent-replay-state.txt
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_concurrent_replay.cmake
    )
    set_tests_properties(cli-concurrent-replay PROPERTIES TIMEOUT 30)
endif()

install(TARGETS authority-checker-rt RUNTIME DESTINATION bin)

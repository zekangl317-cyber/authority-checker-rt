if(DEFINED WORKER_INDEX)
    file(TOUCH "${READY_PREFIX}${WORKER_INDEX}")
    set(WAIT_ATTEMPTS 0)
    while(NOT EXISTS "${GATE}")
        if(WAIT_ATTEMPTS GREATER_EQUAL 500)
            message(FATAL_ERROR "concurrent replay worker timed out waiting for start gate")
        endif()
        execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 0.02)
        math(EXPR WAIT_ATTEMPTS "${WAIT_ATTEMPTS} + 1")
    endwhile()

    execute_process(
        COMMAND "${EXECUTABLE}"
            --certificate "${FIXTURE}"
            --state "${STATE}"
            --expected-software-version drive-stack-3.2.0
            --expected-policy-version 2026.07
            --expected-policy-sha256 099a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece
        RESULT_VARIABLE RUN_RESULT
        OUTPUT_VARIABLE RUN_OUTPUT
        ERROR_VARIABLE RUN_ERROR
    )
    file(WRITE "${RESULT_PREFIX}${WORKER_INDEX}" "${RUN_RESULT}\n")
    file(WRITE "${OUTPUT_PREFIX}${WORKER_INDEX}" "${RUN_OUTPUT}")
    file(WRITE "${ERROR_PREFIX}${WORKER_INDEX}" "${RUN_ERROR}")
    return()
endif()

if(DEFINED CONTROLLER)
    set(WAIT_ATTEMPTS 0)
    while(TRUE)
        set(ALL_READY TRUE)
        foreach(INDEX RANGE 1 ${PROCESS_COUNT})
            if(NOT EXISTS "${READY_PREFIX}${INDEX}")
                set(ALL_READY FALSE)
            endif()
        endforeach()
        if(ALL_READY)
            break()
        endif()
        if(WAIT_ATTEMPTS GREATER_EQUAL 500)
            message(FATAL_ERROR "concurrent replay controller timed out waiting for workers")
        endif()
        execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 0.02)
        math(EXPR WAIT_ATTEMPTS "${WAIT_ATTEMPTS} + 1")
    endwhile()
    file(TOUCH "${GATE}")
    return()
endif()

if(NOT DEFINED EXECUTABLE OR NOT DEFINED FIXTURE OR NOT DEFINED STATE)
    message(FATAL_ERROR "EXECUTABLE, FIXTURE, and STATE are required")
endif()

set(PROCESS_COUNT 16)
set(WORK_DIRECTORY "${STATE}.concurrent")
set(GATE "${WORK_DIRECTORY}/start")
set(READY_PREFIX "${WORK_DIRECTORY}/ready-")
set(RESULT_PREFIX "${WORK_DIRECTORY}/result-")
set(OUTPUT_PREFIX "${WORK_DIRECTORY}/output-")
set(ERROR_PREFIX "${WORK_DIRECTORY}/error-")

file(REMOVE_RECURSE "${WORK_DIRECTORY}")
file(MAKE_DIRECTORY "${WORK_DIRECTORY}")
file(GLOB STALE_TEMPORARIES "${STATE}.tmp.*")
file(REMOVE "${STATE}" "${STATE}.lock" "${STATE}.tmp" ${STALE_TEMPORARIES})

set(CONCURRENT_COMMANDS)
foreach(INDEX RANGE 1 ${PROCESS_COUNT})
    list(APPEND CONCURRENT_COMMANDS
        COMMAND "${CMAKE_COMMAND}"
            "-DEXECUTABLE=${EXECUTABLE}"
            "-DFIXTURE=${FIXTURE}"
            "-DSTATE=${STATE}"
            "-DGATE=${GATE}"
            "-DREADY_PREFIX=${READY_PREFIX}"
            "-DRESULT_PREFIX=${RESULT_PREFIX}"
            "-DOUTPUT_PREFIX=${OUTPUT_PREFIX}"
            "-DERROR_PREFIX=${ERROR_PREFIX}"
            "-DWORKER_INDEX=${INDEX}"
            -P "${CMAKE_CURRENT_LIST_FILE}"
    )
endforeach()
list(APPEND CONCURRENT_COMMANDS
    COMMAND "${CMAKE_COMMAND}"
        "-DGATE=${GATE}"
        "-DREADY_PREFIX=${READY_PREFIX}"
        "-DPROCESS_COUNT=${PROCESS_COUNT}"
        -DCONTROLLER=1
        -P "${CMAKE_CURRENT_LIST_FILE}"
)

execute_process(
    ${CONCURRENT_COMMANDS}
    RESULTS_VARIABLE HELPER_RESULTS
    ERROR_VARIABLE HELPER_ERROR
)

foreach(HELPER_RESULT IN LISTS HELPER_RESULTS)
    if(NOT HELPER_RESULT EQUAL 0)
        message(FATAL_ERROR
            "concurrent replay helper failed: results=${HELPER_RESULTS} err=${HELPER_ERROR}")
    endif()
endforeach()

set(ALLOW_COUNT 0)
set(REPLAY_COUNT 0)
set(FAILURES "")
foreach(INDEX RANGE 1 ${PROCESS_COUNT})
    if(NOT EXISTS "${RESULT_PREFIX}${INDEX}"
        OR NOT EXISTS "${OUTPUT_PREFIX}${INDEX}"
        OR NOT EXISTS "${ERROR_PREFIX}${INDEX}")
        message(FATAL_ERROR "concurrent replay worker ${INDEX} did not complete")
    endif()
    file(READ "${RESULT_PREFIX}${INDEX}" RUN_RESULT)
    file(READ "${OUTPUT_PREFIX}${INDEX}" RUN_OUTPUT)
    file(READ "${ERROR_PREFIX}${INDEX}" RUN_ERROR)
    string(STRIP "${RUN_RESULT}" RUN_RESULT)
    if(RUN_RESULT EQUAL 0 AND RUN_OUTPUT MATCHES "\\\"code\\\":\\\"ALLOW\\\"")
        math(EXPR ALLOW_COUNT "${ALLOW_COUNT} + 1")
    elseif(RUN_RESULT EQUAL 16 AND RUN_OUTPUT MATCHES "\\\"code\\\":\\\"E_REPLAY\\\"")
        math(EXPR REPLAY_COUNT "${REPLAY_COUNT} + 1")
    else()
        string(APPEND FAILURES
            "worker ${INDEX}: rc=${RUN_RESULT} out=${RUN_OUTPUT} err=${RUN_ERROR}\n")
    endif()
endforeach()

math(EXPR EXPECTED_REPLAYS "${PROCESS_COUNT} - 1")
if(NOT ALLOW_COUNT EQUAL 1 OR NOT REPLAY_COUNT EQUAL EXPECTED_REPLAYS OR NOT FAILURES STREQUAL "")
    message(FATAL_ERROR
        "expected one ALLOW and ${EXPECTED_REPLAYS} E_REPLAY decisions; "
        "got ALLOW=${ALLOW_COUNT} E_REPLAY=${REPLAY_COUNT}\n${FAILURES}")
endif()

file(GLOB TEMPORARIES "${STATE}.tmp.*")
file(REMOVE "${STATE}" "${STATE}.lock" "${STATE}.tmp" ${TEMPORARIES})
file(REMOVE_RECURSE "${WORK_DIRECTORY}")

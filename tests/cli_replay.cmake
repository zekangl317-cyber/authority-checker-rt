file(GLOB STALE_TEMPORARIES "${STATE}.tmp.*")
file(REMOVE "${STATE}" "${STATE}.lock" "${STATE}.tmp" ${STALE_TEMPORARIES})

set(COMMON_ARGS
    --state "${STATE}"
    --expected-software-version drive-stack-3.2.0
    --expected-policy-version 2026.07
    --expected-policy-sha256 099a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece
)

execute_process(
    COMMAND "${EXECUTABLE}" --certificate "${FIXTURE}" ${COMMON_ARGS}
    RESULT_VARIABLE FIRST_RESULT
    OUTPUT_VARIABLE FIRST_OUTPUT
    ERROR_VARIABLE FIRST_ERROR
)
if(NOT FIRST_RESULT EQUAL 0 OR NOT FIRST_OUTPUT MATCHES "\\\"code\\\":\\\"ALLOW\\\"")
    message(FATAL_ERROR "first CLI decision failed: rc=${FIRST_RESULT} out=${FIRST_OUTPUT} err=${FIRST_ERROR}")
endif()

execute_process(
    COMMAND "${EXECUTABLE}" --certificate "${FIXTURE2}" ${COMMON_ARGS}
    RESULT_VARIABLE SECOND_RESULT
    OUTPUT_VARIABLE SECOND_OUTPUT
    ERROR_VARIABLE SECOND_ERROR
)
if(NOT SECOND_RESULT EQUAL 0 OR NOT SECOND_OUTPUT MATCHES "\\\"sequence\\\":2")
    message(FATAL_ERROR "monotonic update failed: rc=${SECOND_RESULT} out=${SECOND_OUTPUT} err=${SECOND_ERROR}")
endif()

execute_process(
    COMMAND "${EXECUTABLE}" --certificate "${FIXTURE}" ${COMMON_ARGS}
    RESULT_VARIABLE THIRD_RESULT
    OUTPUT_VARIABLE THIRD_OUTPUT
    ERROR_VARIABLE THIRD_ERROR
)
if(NOT THIRD_RESULT EQUAL 16 OR NOT THIRD_OUTPUT MATCHES "\\\"code\\\":\\\"E_REPLAY\\\"")
    message(FATAL_ERROR "replay was not rejected: rc=${THIRD_RESULT} out=${THIRD_OUTPUT} err=${THIRD_ERROR}")
endif()

file(GLOB TEMPORARIES "${STATE}.tmp.*")
file(REMOVE "${STATE}" "${STATE}.lock" "${STATE}.tmp" ${TEMPORARIES})

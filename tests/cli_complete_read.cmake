file(READ "${FIXTURE}" CERTIFICATE)
file(WRITE "${ATTACKED}" "${CERTIFICATE}TRAILING\n")
file(GLOB STALE_TEMPORARIES "${STATE}.tmp.*")
file(REMOVE "${STATE}" "${STATE}.lock" "${STATE}.tmp" ${STALE_TEMPORARIES})

execute_process(
    COMMAND "${EXECUTABLE}"
        --certificate "${ATTACKED}"
        --state "${STATE}"
        --expected-software-version drive-stack-3.2.0
        --expected-policy-version 2026.07
        --expected-policy-sha256 099a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece
    RESULT_VARIABLE RESULT
    OUTPUT_VARIABLE OUTPUT
    ERROR_VARIABLE ERROR
)
if(NOT RESULT EQUAL 12 OR NOT OUTPUT MATCHES "\"code\":\"E_FORMAT\"")
    message(FATAL_ERROR "trailing certificate bytes were not rejected: rc=${RESULT} out=${OUTPUT} err=${ERROR}")
endif()
if(EXISTS "${STATE}")
    message(FATAL_ERROR "rejected trailing bytes must not create replay state")
endif()

file(GLOB TEMPORARIES "${STATE}.tmp.*")
file(REMOVE "${ATTACKED}" "${STATE}" "${STATE}.lock" "${STATE}.tmp" ${TEMPORARIES})

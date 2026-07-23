#ifndef AUTHORITY_CHECKER_STATE_HPP
#define AUTHORITY_CHECKER_STATE_HPP

#include <cstdint>
#include <filesystem>
#include <string>

#include "authority_checker/checker.hpp"

namespace authority_checker {

struct ReplayState {
    bool exists = false;
    std::string policy_id;
    std::string software_version;
    std::string policy_version;
    std::string policy_sha256;
    std::uint64_t sequence = 0;
};

// Serializes replay-state readers and writers across processes. begin() acquires
// an exclusive sidecar-file lock before reading state; commit() durably replaces
// state while that lock remains held. A missing state file is valid empty state.
class ReplayStateTransaction {
public:
    ReplayStateTransaction() noexcept = default;
    ~ReplayStateTransaction();

    ReplayStateTransaction(const ReplayStateTransaction&) = delete;
    ReplayStateTransaction& operator=(const ReplayStateTransaction&) = delete;
    ReplayStateTransaction(ReplayStateTransaction&&) = delete;
    ReplayStateTransaction& operator=(ReplayStateTransaction&&) = delete;

    bool begin(
        const std::filesystem::path& path,
        ReplayState& state,
        std::string& error_code,
        std::string& error_message);

    bool commit(
        const Decision& accepted,
        std::string& error_code,
        std::string& error_message);

    // Explicit release lets an accepted CLI invocation fail closed if the
    // platform reports an unlock/close error. The destructor is a fallback.
    bool finish(std::string& error_code, std::string& error_message);

private:
    std::filesystem::path path_;
    std::intptr_t lock_handle_ = -1;
    bool active_ = false;
};

}  // namespace authority_checker

#endif

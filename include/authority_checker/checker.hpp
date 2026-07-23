#ifndef AUTHORITY_CHECKER_CHECKER_HPP
#define AUTHORITY_CHECKER_CHECKER_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace authority_checker {

struct Limits {
    std::size_t max_certificate_bytes = 262144;
    std::size_t max_line_bytes = 8192;
    std::size_t max_nodes = 256;
    std::size_t max_edges = 1024;
    std::size_t max_constraints = 256;
    std::size_t max_path_nodes = 256;
};

struct Bindings {
    std::string software_version;
    std::string policy_version;
    std::string policy_sha256;
};

struct Decision {
    bool allowed = false;
    int exit_code = 12;
    std::string code;
    std::string message;
    std::string policy_id;
    std::string software_version;
    std::string policy_version;
    std::string policy_sha256;
    std::uint64_t sequence = 0;
};

// Validate a complete certificate against trusted deployment bindings and the
// last accepted sequence. The function has no filesystem or Python dependency.
Decision check_certificate(
    std::string_view certificate,
    const Bindings& bindings,
    std::uint64_t last_accepted_sequence,
    const Limits& limits = Limits{});

// Return a stable one-line JSON representation (without a trailing newline).
std::string decision_json(const Decision& decision);

}  // namespace authority_checker

#endif


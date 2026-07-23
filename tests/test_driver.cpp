#include "authority_checker/checker.hpp"

#include "sha256.hpp"

#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr const char* kPolicyHash = "099a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece";
constexpr const char* kOvergrantPolicyHash = "ab8ac88c4d92e1b6af5988446b4eb543109382d58dcb0c1844b634bb4bc91ce9";

std::string read_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("unable to open fixture");
    }
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

authority_checker::Bindings bindings() {
    return {"drive-stack-3.2.0", "2026.07", kPolicyHash};
}

void replace_once(std::string& text, const std::string& old_value, const std::string& new_value) {
    const std::size_t position = text.find(old_value);
    if (position == std::string::npos || text.find(old_value, position + old_value.size()) != std::string::npos) {
        throw std::runtime_error("test replacement is not unique");
    }
    text.replace(position, old_value.size(), new_value);
}

std::vector<std::string> lines_of(const std::string& text) {
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start < text.size()) {
        const std::size_t end = text.find('\n', start);
        if (end == std::string::npos) {
            throw std::runtime_error("fixture lacks final LF");
        }
        lines.push_back(text.substr(start, end - start));
        start = end + 1U;
    }
    return lines;
}

std::string join(const std::vector<std::string>& lines, std::size_t begin, std::size_t end) {
    std::string result;
    for (std::size_t index = begin; index < end; ++index) {
        result += lines[index] + "\n";
    }
    return result;
}

std::size_t find_prefix(const std::vector<std::string>& lines, const std::string& prefix) {
    for (std::size_t index = 0; index < lines.size(); ++index) {
        if (lines[index].rfind(prefix, 0) == 0U) {
            return index;
        }
    }
    throw std::runtime_error("record prefix not found");
}

std::string rebind(std::string text) {
    auto lines = lines_of(text);
    const std::size_t graph_hash = find_prefix(lines, "GRAPH-SHA256 ");
    const std::size_t graph_begin = find_prefix(lines, "NODE-COUNT ");
    const std::size_t graph_end = find_prefix(lines, "PATH-COUNT ");
    lines[graph_hash] = "GRAPH-SHA256 " + authority_checker::sha256(join(lines, graph_begin, graph_end));
    const std::size_t body_hash = find_prefix(lines, "BODY-SHA256 ");
    lines[body_hash] = "BODY-SHA256 " + authority_checker::sha256(join(lines, 0, body_hash));
    return join(lines, 0, lines.size());
}

std::string remove_constraints_and_witnesses(std::string text) {
    const auto lines = lines_of(text);
    const std::size_t required = find_prefix(lines, "REQUIRED-COUNT ");
    std::vector<std::string> attacked(lines.begin(), lines.begin() + static_cast<std::ptrdiff_t>(required));
    attacked.push_back("REQUIRED-COUNT 0");
    attacked.push_back("FORBIDDEN-COUNT 0");
    attacked.push_back("PATH-COUNT 0");
    attacked.push_back("CUT-COUNT 0");
    attacked.push_back("BODY-SHA256 " + std::string(64U, '0'));
    attacked.push_back("END");
    return rebind(join(attacked, 0, attacked.size()));
}

bool expect_code(const authority_checker::Decision& decision, bool allowed, const std::string& code) {
    if (decision.allowed != allowed || decision.code != code) {
        std::cerr << "expected allowed=" << allowed << " code=" << code
                  << " but got " << authority_checker::decision_json(decision) << '\n';
        return false;
    }
    return true;
}

bool run(const std::string& scenario, const std::string& fixture) {
    std::string text = read_file(fixture);
    if (scenario == "positive") {
        const auto decision = authority_checker::check_certificate(text, bindings(), 0);
        return expect_code(decision, true, "ALLOW") && decision.sequence == 1U;
    }
    if (scenario == "tamper") {
        replace_once(text, "POLICY-ID vehicle-city-demo", "POLICY-ID vehicle-city-demu");
        return expect_code(authority_checker::check_certificate(text, bindings(), 0), false, "E_BODY_DIGEST");
    }
    if (scenario == "replay") {
        const auto first = authority_checker::check_certificate(text, bindings(), 0);
        if (!expect_code(first, true, "ALLOW")) {
            return false;
        }
        return expect_code(
            authority_checker::check_certificate(text, bindings(), first.sequence), false, "E_REPLAY");
    }
    if (scenario == "version") {
        auto wrong = bindings();
        wrong.software_version = "drive-stack-3.2.1";
        if (!expect_code(
                authority_checker::check_certificate(text, wrong, 0), false, "E_VERSION_BINDING")) {
            return false;
        }
        wrong = bindings();
        wrong.policy_version = "2026.08";
        return expect_code(authority_checker::check_certificate(text, wrong, 0), false, "E_VERSION_BINDING");
    }
    if (scenario == "binding") {
        auto wrong = bindings();
        wrong.policy_sha256 = "199a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece";
        return expect_code(
            authority_checker::check_certificate(text, wrong, 0), false, "E_POLICY_DIGEST_BINDING");
    }
    if (scenario == "semantic-binding") {
        text = remove_constraints_and_witnesses(text);
        return expect_code(
            authority_checker::check_certificate(text, bindings(), 0), false, "E_POLICY_DIGEST");
    }
    if (scenario == "limit") {
        authority_checker::Limits limits;
        text.assign(limits.max_certificate_bytes + 1U, 'A');
        return expect_code(
            authority_checker::check_certificate(text, bindings(), 0, limits), false, "E_LIMIT");
    }
    if (scenario == "path-size-max") {
        authority_checker::Limits limits;
        limits.max_certificate_bytes = std::numeric_limits<std::size_t>::max();
        limits.max_line_bytes = std::numeric_limits<std::size_t>::max();
        limits.max_nodes = std::numeric_limits<std::size_t>::max();
        limits.max_edges = std::numeric_limits<std::size_t>::max();
        limits.max_constraints = std::numeric_limits<std::size_t>::max();
        limits.max_path_nodes = std::numeric_limits<std::size_t>::max();
        replace_once(
            text,
            "PATH autonomy vehicle.brake 3 ",
            "PATH autonomy vehicle.brake "
                + std::to_string(std::numeric_limits<std::size_t>::max()) + " ");
        const auto first = authority_checker::check_certificate(text, bindings(), 0, limits);
        const auto second = authority_checker::check_certificate(text, bindings(), 0, limits);
        if (!expect_code(first, false, "E_FORMAT")
            || !expect_code(second, false, "E_FORMAT")) {
            return false;
        }
        const std::string first_json = authority_checker::decision_json(first);
        const std::string second_json = authority_checker::decision_json(second);
        if (first_json != second_json) {
            std::cerr << "maximum PATH count produced nondeterministic decisions: "
                      << first_json << " != " << second_json << '\n';
            return false;
        }
        return true;
    }
    if (scenario == "malformed") {
        replace_once(text, "AUTHZ-CERTIFICATE 1\n", "AUTHZ-CERTIFICATE 1\r\n");
        return expect_code(authority_checker::check_certificate(text, bindings(), 0), false, "E_FORMAT");
    }
    if (scenario == "ascii-token") {
        std::string non_ascii_policy = "POLICY-ID v";
        non_ascii_policy.push_back(static_cast<char>(0xc3));
        non_ascii_policy.push_back(static_cast<char>(0xa9));
        non_ascii_policy += "hicle-city-demo";
        replace_once(text, "POLICY-ID vehicle-city-demo", non_ascii_policy);
        text = rebind(text);
        return expect_code(
            authority_checker::check_certificate(text, bindings(), 0), false, "E_FORMAT");
    }
    if (scenario == "forbidden") {
        replace_once(
            text,
            "EDGE telemetry steering_controller telemetry.steer.invoke 0",
            "EDGE telemetry steering_controller telemetry.steer.invoke 1");
        replace_once(text, std::string("POLICY-SHA256 ") + kPolicyHash,
                     std::string("POLICY-SHA256 ") + kOvergrantPolicyHash);
        text = rebind(text);
        auto overgrant_bindings = bindings();
        overgrant_bindings.policy_sha256 = kOvergrantPolicyHash;
        return expect_code(
            authority_checker::check_certificate(text, overgrant_bindings, 0), false, "E_FORBIDDEN_REACHABLE");
    }
    if (scenario == "witness") {
        replace_once(
            text,
            "service.brake.invoke effect.brake.command\n",
            "service.brake.invoke effect.steer.command\n");
        text = rebind(text);
        return expect_code(
            authority_checker::check_certificate(text, bindings(), 0), false, "E_PATH_WITNESS");
    }
    throw std::runtime_error("unknown scenario");
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "usage: checker-tests SCENARIO FIXTURE\n";
        return 2;
    }
    try {
        return run(argv[1], argv[2]) ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "test setup failure: " << error.what() << '\n';
        return 2;
    }
}

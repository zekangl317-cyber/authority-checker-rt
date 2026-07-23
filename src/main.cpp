#include "authority_checker/checker.hpp"
#include "authority_checker/state.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {

authority_checker::Decision rejection(std::string code, std::string message, int exit_code) {
    authority_checker::Decision result;
    result.allowed = false;
    result.exit_code = exit_code;
    result.code = std::move(code);
    result.message = std::move(message);
    return result;
}

int emit(const authority_checker::Decision& decision) {
    std::cout << authority_checker::decision_json(decision) << '\n';
    return decision.exit_code;
}

bool read_certificate(
    const std::filesystem::path& path,
    std::string& contents,
    authority_checker::Decision& error) {
    const authority_checker::Limits limits;
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        error = rejection("E_IO", "unable to open certificate file", 11);
        return false;
    }

    contents.clear();
    contents.reserve(limits.max_certificate_bytes);
    std::array<char, 8192> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count < 0) {
            error = rejection("E_IO", "unable to read complete certificate file", 11);
            return false;
        }
        const auto bytes = static_cast<std::size_t>(count);
        if (bytes > limits.max_certificate_bytes - contents.size()) {
            error = rejection("E_LIMIT", "certificate exceeds the byte limit", 13);
            return false;
        }
        contents.append(buffer.data(), bytes);
    }
    if (!input.eof()) {
        error = rejection("E_IO", "unable to read complete certificate file", 11);
        return false;
    }
    return true;
}

void print_help() {
    std::cout
        << "authority-checker-rt 0.1.0\n"
        << "Usage:\n"
        << "  authority-checker-rt --certificate FILE --state FILE \\\n"
        << "    --expected-software-version TOKEN --expected-policy-version TOKEN \\\n"
        << "    --expected-policy-sha256 HEX\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::vector<std::string> arguments(argv + 1, argv + argc);
    if (arguments.size() == 1U && arguments[0] == "--help") {
        print_help();
        return 0;
    }
    const std::map<std::string, std::string*> expected_flags = {
        {"--certificate", nullptr},
        {"--state", nullptr},
        {"--expected-software-version", nullptr},
        {"--expected-policy-version", nullptr},
        {"--expected-policy-sha256", nullptr},
    };
    std::map<std::string, std::string> values;
    for (std::size_t index = 0; index < arguments.size();) {
        const std::string& flag = arguments[index];
        if (expected_flags.count(flag) == 0U || index + 1U >= arguments.size() || values.count(flag) != 0U) {
            return emit(rejection("E_USAGE", "expected each required flag exactly once", 10));
        }
        values.emplace(flag, arguments[index + 1U]);
        index += 2U;
    }
    if (values.size() != expected_flags.size()) {
        return emit(rejection("E_USAGE", "expected each required flag exactly once", 10));
    }

    const authority_checker::Bindings bindings{
        values.at("--expected-software-version"),
        values.at("--expected-policy-version"),
        values.at("--expected-policy-sha256"),
    };
    authority_checker::ReplayState state;
    authority_checker::ReplayStateTransaction state_transaction;
    std::string state_code;
    std::string state_message;
    if (!state_transaction.begin(values.at("--state"), state, state_code, state_message)) {
        return emit(rejection(state_code, state_message, 18));
    }
    if (state.exists
        && (state.software_version != bindings.software_version
            || state.policy_version != bindings.policy_version
            || state.policy_sha256 != bindings.policy_sha256)) {
        return emit(rejection("E_STATE_BINDING", "replay state belongs to different deployment bindings", 18));
    }

    std::string certificate;
    authority_checker::Decision io_error;
    if (!read_certificate(values.at("--certificate"), certificate, io_error)) {
        return emit(io_error);
    }
    auto decision = authority_checker::check_certificate(certificate, bindings, state.sequence);
    if (!decision.allowed) {
        return emit(decision);
    }
    if (state.exists && state.policy_id != decision.policy_id) {
        return emit(rejection("E_STATE_BINDING", "replay state belongs to a different policy id", 18));
    }
    if (!state_transaction.commit(decision, state_code, state_message)) {
        return emit(rejection(state_code, state_message, 18));
    }
    if (!state_transaction.finish(state_code, state_message)) {
        return emit(rejection(state_code, state_message, 18));
    }
    return emit(decision);
}

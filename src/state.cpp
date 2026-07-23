#include "authority_checker/state.hpp"

#include "sha256.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <sstream>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace authority_checker {
namespace {

constexpr std::uintmax_t kMaxStateBytes = 4096;

bool valid_token(const std::string& value) {
    if (value.empty() || value.size() > 64U) {
        return false;
    }
    if (std::isalnum(static_cast<unsigned char>(value.front())) == 0) {
        return false;
    }
    return std::all_of(value.begin() + 1, value.end(), [](char character) {
        const auto byte = static_cast<unsigned char>(character);
        return std::isalnum(byte) != 0 || character == '.' || character == '_'
            || character == ':' || character == '-';
    });
}

bool valid_hash(const std::string& value) {
    return value.size() == 64U && std::all_of(value.begin(), value.end(), [](char character) {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
    });
}

std::vector<std::string> tokens(const std::string& line) {
    std::vector<std::string> result;
    if (line.empty() || line.front() == ' ' || line.back() == ' ' || line.find("  ") != std::string::npos) {
        return result;
    }
    std::istringstream input(line);
    std::string value;
    while (input >> value) {
        result.push_back(value);
    }
    return result;
}

bool parse_sequence(const std::string& text, std::uint64_t& sequence) {
    if (text.empty() || (text.size() > 1U && text.front() == '0')) {
        return false;
    }
    sequence = 0;
    for (const char character : text) {
        if (character < '0' || character > '9') {
            return false;
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(character - '0');
        if (sequence > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
            return false;
        }
        sequence = sequence * 10U + digit;
    }
    return sequence > 0U && sequence <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
}

bool set_error(std::string& code, std::string& message, std::string value, std::string description) {
    code = std::move(value);
    message = std::move(description);
    return false;
}

std::string state_body(const Decision& decision) {
    std::ostringstream output;
    output << "AUTHORITY-CHECKER-STATE 1\n"
           << "POLICY-ID " << decision.policy_id << "\n"
           << "SOFTWARE-VERSION " << decision.software_version << "\n"
           << "POLICY-VERSION " << decision.policy_version << "\n"
           << "POLICY-SHA256 " << decision.policy_sha256 << "\n"
           << "SEQUENCE " << decision.sequence << "\n";
    return output.str();
}

#ifdef _WIN32

bool write_all(HANDLE file, const std::string& text) {
    std::size_t offset = 0;
    while (offset < text.size()) {
        const std::size_t remaining = text.size() - offset;
        const DWORD chunk = static_cast<DWORD>(
            std::min(remaining, static_cast<std::size_t>(std::numeric_limits<DWORD>::max())));
        DWORD written = 0;
        if (WriteFile(file, text.data() + offset, chunk, &written, nullptr) == 0 || written == 0U) {
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

bool create_unique_temporary(
    const std::filesystem::path& path,
    std::filesystem::path& temporary,
    HANDLE& file,
    std::string& error_code,
    std::string& error_message) {
    constexpr wchar_t hex[] = L"0123456789abcdef";
    for (unsigned int attempt = 0; attempt < 16U; ++attempt) {
        std::array<unsigned char, 16> random_bytes{};
        if (BCryptGenRandom(
                nullptr,
                random_bytes.data(),
                static_cast<ULONG>(random_bytes.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return set_error(
                error_code,
                error_message,
                "E_STATE_IO",
                "unable to generate a replay-state temporary name");
        }
        std::wstring suffix = L".tmp.";
        suffix.reserve(5U + random_bytes.size() * 2U);
        for (const unsigned char byte : random_bytes) {
            suffix.push_back(hex[byte >> 4U]);
            suffix.push_back(hex[byte & 0x0fU]);
        }
        temporary = path;
        temporary += suffix;
        file = CreateFileW(
            temporary.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            return true;
        }
        const DWORD create_error = GetLastError();
        if (create_error != ERROR_FILE_EXISTS && create_error != ERROR_ALREADY_EXISTS) {
            return set_error(
                error_code,
                error_message,
                "E_STATE_IO",
                "unable to create replay-state temporary file");
        }
    }
    return set_error(
        error_code,
        error_message,
        "E_STATE_IO",
        "unable to allocate a unique replay-state temporary file");
}

bool write_and_replace_state(
    const std::filesystem::path& path,
    const std::string& text,
    std::string& error_code,
    std::string& error_message) {
    std::filesystem::path temporary;
    HANDLE file = INVALID_HANDLE_VALUE;
    if (!create_unique_temporary(path, temporary, file, error_code, error_message)) {
        return false;
    }
    if (!write_all(file, text)) {
        CloseHandle(file);
        DeleteFileW(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to write replay-state temporary file");
    }
    if (FlushFileBuffers(file) == 0) {
        CloseHandle(file);
        DeleteFileW(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to flush replay-state temporary file");
    }
    if (CloseHandle(file) == 0) {
        DeleteFileW(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to close replay-state temporary file");
    }
    if (MoveFileExW(
            temporary.c_str(),
            path.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
        DeleteFileW(temporary.c_str());
        return set_error(error_code, error_message, "E_STATE_IO", "unable to replace replay state");
    }
    return true;
}

bool release_lock(std::intptr_t lock_handle) noexcept {
    const HANDLE file = reinterpret_cast<HANDLE>(lock_handle);
    OVERLAPPED range{};
    const bool unlocked = UnlockFileEx(file, 0, MAXDWORD, MAXDWORD, &range) != 0;
    const bool closed = CloseHandle(file) != 0;
    return unlocked && closed;
}

#else

bool write_all(int file, const std::string& text) {
    std::size_t offset = 0;
    while (offset < text.size()) {
        const ssize_t written = ::write(file, text.data() + offset, text.size() - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (written == 0) {
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

bool flush_file(int file) {
    while (::fsync(file) != 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    return true;
}

bool write_and_replace_state(
    const std::filesystem::path& path,
    const std::string& text,
    std::string& error_code,
    std::string& error_message) {
    std::string name_template = path.string() + ".tmp.XXXXXX";
    std::vector<char> mutable_name(name_template.begin(), name_template.end());
    mutable_name.push_back('\0');
    const int temporary_file = ::mkstemp(mutable_name.data());
    if (temporary_file < 0) {
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to create replay-state temporary file");
    }
    const std::filesystem::path temporary(mutable_name.data());
    const int descriptor_flags = ::fcntl(temporary_file, F_GETFD);
    if (descriptor_flags < 0 || ::fcntl(temporary_file, F_SETFD, descriptor_flags | FD_CLOEXEC) != 0) {
        ::close(temporary_file);
        ::unlink(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to secure replay-state temporary file");
    }
    if (!write_all(temporary_file, text)) {
        ::close(temporary_file);
        ::unlink(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to write replay-state temporary file");
    }
    if (!flush_file(temporary_file)) {
        ::close(temporary_file);
        ::unlink(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to flush replay-state temporary file");
    }
    if (::close(temporary_file) != 0) {
        ::unlink(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to close replay-state temporary file");
    }

    const std::filesystem::path parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    int directory_flags = O_RDONLY;
#ifdef O_DIRECTORY
    directory_flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
    directory_flags |= O_CLOEXEC;
#endif
    int directory = -1;
    do {
        directory = ::open(parent.c_str(), directory_flags);
    } while (directory < 0 && errno == EINTR);
    if (directory < 0) {
        ::unlink(temporary.c_str());
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to open replay-state directory");
    }
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        ::close(directory);
        ::unlink(temporary.c_str());
        return set_error(error_code, error_message, "E_STATE_IO", "unable to replace replay state");
    }
    const bool directory_flushed = flush_file(directory);
    const bool directory_closed = ::close(directory) == 0;
    if (!directory_flushed || !directory_closed) {
        return set_error(
            error_code, error_message, "E_STATE_IO", "unable to make replay-state replacement durable");
    }
    return true;
}

bool release_lock(std::intptr_t lock_handle) noexcept {
    const int file = static_cast<int>(lock_handle);
    bool unlocked = false;
    while (true) {
        if (::flock(file, LOCK_UN) == 0) {
            unlocked = true;
            break;
        }
        if (errno != EINTR) {
            break;
        }
    }
    const bool closed = ::close(file) == 0;
    return unlocked && closed;
}

#endif

bool load_replay_state_file(
    const std::filesystem::path& path,
    ReplayState& state,
    std::string& error_code,
    std::string& error_message) {
    state = ReplayState{};
    std::error_code filesystem_error;
    const bool exists = std::filesystem::exists(path, filesystem_error);
    if (filesystem_error) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to inspect replay state");
    }
    if (!exists) {
        return true;
    }
    const auto size = std::filesystem::file_size(path, filesystem_error);
    if (filesystem_error) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to size replay state");
    }
    if (size == 0U || size > kMaxStateBytes) {
        return set_error(error_code, error_message, "E_STATE_FORMAT", "replay state has an invalid size");
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to read replay state");
    }
    std::string text(static_cast<std::size_t>(size), '\0');
    input.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (!input || input.gcount() != static_cast<std::streamsize>(text.size())) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to read complete replay state");
    }
    if (text.back() != '\n' || text.find('\r') != std::string::npos) {
        return set_error(error_code, error_message, "E_STATE_FORMAT", "replay state is not canonical LF text");
    }
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (character != '\n' && (byte < 0x20U || byte > 0x7eU)) {
            return set_error(error_code, error_message, "E_STATE_FORMAT", "replay state contains invalid bytes");
        }
    }

    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start < text.size()) {
        const std::size_t end = text.find('\n', start);
        if (end == start) {
            return set_error(error_code, error_message, "E_STATE_FORMAT", "replay state contains a blank record");
        }
        lines.push_back(text.substr(start, end - start));
        start = end + 1U;
    }
    if (lines.size() != 8U) {
        return set_error(error_code, error_message, "E_STATE_FORMAT", "replay state record count is invalid");
    }
    const auto header = tokens(lines[0]);
    const auto policy_id = tokens(lines[1]);
    const auto software = tokens(lines[2]);
    const auto policy = tokens(lines[3]);
    const auto digest = tokens(lines[4]);
    const auto sequence = tokens(lines[5]);
    const auto state_digest = tokens(lines[6]);
    const auto end = tokens(lines[7]);
    if (header != std::vector<std::string>{"AUTHORITY-CHECKER-STATE", "1"}
        || policy_id.size() != 2U || policy_id[0] != "POLICY-ID" || !valid_token(policy_id[1])
        || software.size() != 2U || software[0] != "SOFTWARE-VERSION" || !valid_token(software[1])
        || policy.size() != 2U || policy[0] != "POLICY-VERSION" || !valid_token(policy[1])
        || digest.size() != 2U || digest[0] != "POLICY-SHA256" || !valid_hash(digest[1])
        || sequence.size() != 2U || sequence[0] != "SEQUENCE"
        || state_digest.size() != 2U || state_digest[0] != "STATE-SHA256" || !valid_hash(state_digest[1])
        || end != std::vector<std::string>{"END"}) {
        return set_error(error_code, error_message, "E_STATE_FORMAT", "replay state records are malformed");
    }
    std::uint64_t parsed_sequence = 0;
    if (!parse_sequence(sequence[1], parsed_sequence)) {
        return set_error(error_code, error_message, "E_STATE_FORMAT", "replay sequence is invalid");
    }
    std::string body;
    for (std::size_t index = 0; index < 6U; ++index) {
        body += lines[index] + "\n";
    }
    if (sha256(body) != state_digest[1]) {
        return set_error(error_code, error_message, "E_STATE_DIGEST", "replay state digest does not match");
    }

    state.exists = true;
    state.policy_id = policy_id[1];
    state.software_version = software[1];
    state.policy_version = policy[1];
    state.policy_sha256 = digest[1];
    state.sequence = parsed_sequence;
    return true;
}

bool save_replay_state_file(
    const std::filesystem::path& path,
    const Decision& accepted,
    std::string& error_code,
    std::string& error_message) {
    if (!accepted.allowed || accepted.sequence == 0U) {
        return set_error(error_code, error_message, "E_STATE_ARGUMENT", "only accepted decisions can update replay state");
    }
    const std::string body = state_body(accepted);
    const std::string text = body + "STATE-SHA256 " + sha256(body) + "\nEND\n";
    return write_and_replace_state(path, text, error_code, error_message);
}

}  // namespace

ReplayStateTransaction::~ReplayStateTransaction() {
    if (active_) {
        release_lock(lock_handle_);
    }
}

bool ReplayStateTransaction::begin(
    const std::filesystem::path& path,
    ReplayState& state,
    std::string& error_code,
    std::string& error_message) {
    if (active_) {
        return set_error(
            error_code, error_message, "E_STATE_ARGUMENT", "replay-state transaction is already active");
    }
    path_ = path;
    std::filesystem::path lock_path = path_;
    lock_path += ".lock";
#ifdef _WIN32
    const HANDLE file = CreateFileW(
        lock_path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to open replay-state lock");
    }
    OVERLAPPED range{};
    if (LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &range) == 0) {
        CloseHandle(file);
        return set_error(error_code, error_message, "E_STATE_IO", "unable to acquire replay-state lock");
    }
    lock_handle_ = reinterpret_cast<std::intptr_t>(file);
#else
    int open_flags = O_RDWR | O_CREAT;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int file = -1;
    do {
        file = ::open(lock_path.c_str(), open_flags, static_cast<mode_t>(0600));
    } while (file < 0 && errno == EINTR);
    if (file < 0) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to open replay-state lock");
    }
    while (::flock(file, LOCK_EX) != 0) {
        if (errno != EINTR) {
            ::close(file);
            return set_error(error_code, error_message, "E_STATE_IO", "unable to acquire replay-state lock");
        }
    }
    lock_handle_ = static_cast<std::intptr_t>(file);
#endif
    active_ = true;
    return load_replay_state_file(path_, state, error_code, error_message);
}

bool ReplayStateTransaction::commit(
    const Decision& accepted,
    std::string& error_code,
    std::string& error_message) {
    if (!active_) {
        return set_error(
            error_code, error_message, "E_STATE_ARGUMENT", "replay-state transaction is not active");
    }
    return save_replay_state_file(path_, accepted, error_code, error_message);
}

bool ReplayStateTransaction::finish(std::string& error_code, std::string& error_message) {
    if (!active_) {
        return true;
    }
    const bool released = release_lock(lock_handle_);
    lock_handle_ = -1;
    active_ = false;
    if (!released) {
        return set_error(error_code, error_message, "E_STATE_IO", "unable to release replay-state lock");
    }
    return true;
}

}  // namespace authority_checker

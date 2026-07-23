#include "authority_checker/checker.hpp"

#include "sha256.hpp"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

namespace authority_checker {
namespace {

struct Failure {
    std::string code;
    std::string message;
    int exit_code;
};

[[noreturn]] void fail(std::string code, std::string message, int exit_code = 12) {
    throw Failure{std::move(code), std::move(message), exit_code};
}

struct Node {
    std::string id;
    std::string kind;
    std::string effect;
};

struct Edge {
    std::string source;
    std::string target;
    std::string authority;
    bool enabled = false;
};

struct Constraint {
    std::string source;
    std::string effect;
};

struct PathWitness {
    std::string source;
    std::string effect;
    std::vector<std::string> nodes;
    std::vector<std::string> authorities;
};

struct CutWitness {
    std::string source;
    std::string effect;
    std::vector<std::string> reachable_nodes;
    std::vector<std::size_t> boundary_edges;
};

struct CertificateData {
    std::string policy_id;
    std::string software_version;
    std::string policy_version;
    std::string policy_sha256;
    std::string graph_sha256;
    std::string body_sha256;
    std::uint64_t sequence = 0;
    std::vector<Node> nodes;
    std::vector<Edge> edges;
    std::vector<Constraint> required;
    std::vector<Constraint> forbidden;
    std::vector<PathWitness> paths;
    std::vector<CutWitness> cuts;
};

bool valid_token(const std::string& value) {
    if (value.empty() || value.size() > 64U) {
        return false;
    }
    const auto is_ascii_alphanumeric = [](char character) {
        return (character >= 'A' && character <= 'Z')
            || (character >= 'a' && character <= 'z')
            || (character >= '0' && character <= '9');
    };
    if (!is_ascii_alphanumeric(value.front())) {
        return false;
    }
    return std::all_of(value.begin() + 1, value.end(), [&](char character) {
        return is_ascii_alphanumeric(character) || character == '.' || character == '_'
            || character == ':' || character == '-';
    });
}

bool valid_hash(const std::string& value) {
    return value.size() == 64U && std::all_of(value.begin(), value.end(), [](char character) {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
    });
}

std::uint64_t parse_unsigned(const std::string& value, const std::string& field) {
    if (value.empty() || (value.size() > 1U && value.front() == '0')) {
        fail("E_FORMAT", field + " is not a canonical unsigned integer");
    }
    std::uint64_t result = 0;
    for (const char character : value) {
        if (character < '0' || character > '9') {
            fail("E_FORMAT", field + " is not an unsigned integer");
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(character - '0');
        if (result > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
            fail("E_FORMAT", field + " overflows uint64");
        }
        result = result * 10U + digit;
    }
    return result;
}

std::size_t bounded_count(const std::string& value, std::size_t maximum, const std::string& field) {
    const std::uint64_t parsed = parse_unsigned(value, field);
    if (parsed > maximum) {
        fail("E_LIMIT", field + " exceeds the configured limit", 13);
    }
    return static_cast<std::size_t>(parsed);
}

std::vector<std::string> split_tokens(const std::string& line) {
    if (line.empty() || line.front() == ' ' || line.back() == ' ' || line.find("  ") != std::string::npos) {
        fail("E_FORMAT", "records must use single-space canonical token separation");
    }
    std::vector<std::string> tokens;
    std::size_t start = 0;
    while (start < line.size()) {
        const std::size_t end = line.find(' ', start);
        if (end == std::string::npos) {
            tokens.push_back(line.substr(start));
            break;
        }
        tokens.push_back(line.substr(start, end - start));
        start = end + 1U;
    }
    return tokens;
}

std::vector<std::string> split_lines(std::string_view text, const Limits& limits) {
    if (text.empty()) {
        fail("E_FORMAT", "certificate is empty");
    }
    if (text.size() > limits.max_certificate_bytes) {
        fail("E_LIMIT", "certificate exceeds the byte limit", 13);
    }
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (character != '\n' && (byte < 0x20U || byte > 0x7eU)) {
            fail("E_FORMAT", "certificate must contain printable ASCII and LF only");
        }
    }
    if (text.back() != '\n') {
        fail("E_FORMAT", "certificate must end with LF");
    }

    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start < text.size()) {
        const std::size_t end = text.find('\n', start);
        const std::size_t length = end - start;
        if (length == 0U) {
            fail("E_FORMAT", "blank certificate records are not allowed");
        }
        if (length > limits.max_line_bytes) {
            fail("E_LIMIT", "certificate record exceeds the line limit", 13);
        }
        lines.emplace_back(text.substr(start, length));
        start = end + 1U;
    }
    return lines;
}

class RecordParser {
public:
    explicit RecordParser(const std::vector<std::string>& lines) : lines_(lines) {}

    std::vector<std::string> take(const std::string& keyword, std::size_t token_count) {
        if (position_ >= lines_.size()) {
            fail("E_FORMAT", "certificate ended before " + keyword);
        }
        auto tokens = split_tokens(lines_[position_++]);
        if (tokens.empty() || tokens.front() != keyword || tokens.size() != token_count) {
            fail("E_FORMAT", "expected canonical " + keyword + " record");
        }
        return tokens;
    }

    std::vector<std::string> take_variable(const std::string& keyword) {
        if (position_ >= lines_.size()) {
            fail("E_FORMAT", "certificate ended before " + keyword);
        }
        auto tokens = split_tokens(lines_[position_++]);
        if (tokens.empty() || tokens.front() != keyword) {
            fail("E_FORMAT", "expected canonical " + keyword + " record");
        }
        return tokens;
    }

    std::size_t position() const { return position_; }
    std::size_t remaining() const { return lines_.size() - position_; }
    bool exhausted() const { return position_ == lines_.size(); }

private:
    const std::vector<std::string>& lines_;
    std::size_t position_ = 0;
};

std::size_t bounded_record_count(
    const std::string& value,
    std::size_t configured_maximum,
    const RecordParser& parser,
    const std::string& field) {
    const std::size_t count = bounded_count(value, configured_maximum, field);
    if (count > parser.remaining()) {
        fail("E_FORMAT", field + " exceeds the remaining certificate records");
    }
    return count;
}

std::string join_lines(const std::vector<std::string>& lines, std::size_t begin, std::size_t end) {
    std::string result;
    for (std::size_t index = begin; index < end; ++index) {
        result.append(lines[index]);
        result.push_back('\n');
    }
    return result;
}

void require_token(const std::string& value, const std::string& field) {
    if (!valid_token(value)) {
        fail("E_FORMAT", field + " is not a valid token");
    }
}

Decision reject(const CertificateData& data, const Failure& failure) {
    Decision decision;
    decision.allowed = false;
    decision.exit_code = failure.exit_code;
    decision.code = failure.code;
    decision.message = failure.message;
    decision.policy_id = data.policy_id;
    decision.software_version = data.software_version;
    decision.policy_version = data.policy_version;
    decision.policy_sha256 = data.policy_sha256;
    decision.sequence = data.sequence;
    return decision;
}

struct GraphIndex {
    std::map<std::string, std::size_t> by_id;
    std::vector<std::vector<std::pair<std::size_t, std::string>>> adjacency;
};

GraphIndex build_graph_index(const CertificateData& data) {
    GraphIndex graph;
    graph.adjacency.resize(data.nodes.size());
    for (std::size_t index = 0; index < data.nodes.size(); ++index) {
        graph.by_id.emplace(data.nodes[index].id, index);
    }
    for (const auto& edge : data.edges) {
        if (!edge.enabled) {
            continue;
        }
        const std::size_t source = graph.by_id.at(edge.source);
        const std::size_t target = graph.by_id.at(edge.target);
        graph.adjacency[source].emplace_back(target, edge.authority);
    }
    for (auto& outgoing : graph.adjacency) {
        std::sort(outgoing.begin(), outgoing.end(), [&data](const auto& left, const auto& right) {
            return std::tie(data.nodes[left.first].id, left.second)
                < std::tie(data.nodes[right.first].id, right.second);
        });
    }
    return graph;
}

std::optional<PathWitness> canonical_path(
    const CertificateData& data,
    const GraphIndex& graph,
    const Constraint& constraint) {
    const auto source_it = graph.by_id.find(constraint.source);
    if (source_it == graph.by_id.end()) {
        return std::nullopt;
    }
    const std::size_t unseen = std::numeric_limits<std::size_t>::max();
    std::vector<std::size_t> predecessor(data.nodes.size(), unseen);
    std::vector<std::string> predecessor_authority(data.nodes.size());
    std::deque<std::size_t> queue;
    predecessor[source_it->second] = source_it->second;
    queue.push_back(source_it->second);
    std::optional<std::size_t> target;

    while (!queue.empty()) {
        const std::size_t current = queue.front();
        queue.pop_front();
        const Node& node = data.nodes[current];
        if (node.kind == "effect" && node.effect == constraint.effect) {
            target = current;
            break;
        }
        for (const auto& next : graph.adjacency[current]) {
            if (predecessor[next.first] == unseen) {
                predecessor[next.first] = current;
                predecessor_authority[next.first] = next.second;
                queue.push_back(next.first);
            }
        }
    }
    if (!target.has_value()) {
        return std::nullopt;
    }

    PathWitness result;
    result.source = constraint.source;
    result.effect = constraint.effect;
    std::size_t cursor = *target;
    while (true) {
        result.nodes.push_back(data.nodes[cursor].id);
        if (cursor == source_it->second) {
            break;
        }
        result.authorities.push_back(predecessor_authority[cursor]);
        cursor = predecessor[cursor];
    }
    std::reverse(result.nodes.begin(), result.nodes.end());
    std::reverse(result.authorities.begin(), result.authorities.end());
    return result;
}

std::vector<std::string> canonical_reachable(
    const CertificateData& data,
    const GraphIndex& graph,
    const std::string& source) {
    const std::size_t start = graph.by_id.at(source);
    std::vector<bool> reached(data.nodes.size(), false);
    std::deque<std::size_t> queue;
    reached[start] = true;
    queue.push_back(start);
    while (!queue.empty()) {
        const std::size_t current = queue.front();
        queue.pop_front();
        for (const auto& next : graph.adjacency[current]) {
            if (!reached[next.first]) {
                reached[next.first] = true;
                queue.push_back(next.first);
            }
        }
    }
    std::vector<std::string> result;
    for (std::size_t index = 0; index < data.nodes.size(); ++index) {
        if (reached[index]) {
            result.push_back(data.nodes[index].id);
        }
    }
    std::sort(result.begin(), result.end());
    return result;
}

std::string json_escape(const std::string& value) {
    std::ostringstream output;
    for (const unsigned char character : value) {
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20U) {
                    output << "\\u00";
                    constexpr char hex[] = "0123456789abcdef";
                    output << hex[(character >> 4U) & 0x0fU] << hex[character & 0x0fU];
                } else {
                    output << static_cast<char>(character);
                }
        }
    }
    return output.str();
}

std::string json_string(const std::string& value) {
    return "\"" + json_escape(value) + "\"";
}

std::string canonical_policy_json(const CertificateData& data) {
    std::set<std::string> grants;
    for (const auto& edge : data.edges) {
        if (edge.enabled) {
            grants.insert(edge.authority);
        }
    }

    std::ostringstream output;
    output << "{\"edges\":[";
    for (std::size_t index = 0; index < data.edges.size(); ++index) {
        if (index != 0U) output << ',';
        const auto& edge = data.edges[index];
        output << "{\"authority\":" << json_string(edge.authority)
               << ",\"from\":" << json_string(edge.source)
               << ",\"to\":" << json_string(edge.target) << '}';
    }
    output << "],\"forbidden_effects\":[";
    for (std::size_t index = 0; index < data.forbidden.size(); ++index) {
        if (index != 0U) output << ',';
        const auto& constraint = data.forbidden[index];
        output << "{\"effect\":" << json_string(constraint.effect)
               << ",\"source\":" << json_string(constraint.source) << '}';
    }
    output << "],\"grants\":[";
    std::size_t grant_index = 0;
    for (const auto& grant : grants) {
        if (grant_index++ != 0U) output << ',';
        output << json_string(grant);
    }
    output << "],\"nodes\":[";
    for (std::size_t index = 0; index < data.nodes.size(); ++index) {
        if (index != 0U) output << ',';
        const auto& node = data.nodes[index];
        output << '{';
        if (node.kind == "effect") {
            output << "\"effect\":" << json_string(node.effect) << ',';
        }
        output << "\"id\":" << json_string(node.id)
               << ",\"kind\":" << json_string(node.kind) << '}';
    }
    output << "],\"policy_id\":" << json_string(data.policy_id)
           << ",\"policy_version\":" << json_string(data.policy_version)
           << ",\"required_effects\":[";
    for (std::size_t index = 0; index < data.required.size(); ++index) {
        if (index != 0U) output << ',';
        const auto& constraint = data.required[index];
        output << "{\"effect\":" << json_string(constraint.effect)
               << ",\"source\":" << json_string(constraint.source) << '}';
    }
    output << "],\"schema_version\":1,\"software_version\":"
           << json_string(data.software_version) << '}';
    return output.str();
}

}  // namespace

Decision check_certificate(
    std::string_view certificate,
    const Bindings& bindings,
    std::uint64_t last_accepted_sequence,
    const Limits& limits) {
    CertificateData data;
    try {
        const auto lines = split_lines(certificate, limits);
        RecordParser parser(lines);

        auto record = parser.take("AUTHZ-CERTIFICATE", 2);
        if (record[1] != "1") {
            fail("E_FORMAT_VERSION", "unsupported certificate format version");
        }
        record = parser.take("POLICY-ID", 2);
        require_token(record[1], "policy id");
        data.policy_id = record[1];
        record = parser.take("SOFTWARE-VERSION", 2);
        require_token(record[1], "software version");
        data.software_version = record[1];
        record = parser.take("POLICY-VERSION", 2);
        require_token(record[1], "policy version");
        data.policy_version = record[1];
        record = parser.take("SEQUENCE", 2);
        data.sequence = parse_unsigned(record[1], "sequence");
        if (data.sequence == 0U || data.sequence > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            fail("E_FORMAT", "sequence must be between 1 and INT64_MAX");
        }
        record = parser.take("POLICY-SHA256", 2);
        if (!valid_hash(record[1])) {
            fail("E_FORMAT", "policy SHA-256 must be 64 lowercase hexadecimal characters");
        }
        data.policy_sha256 = record[1];
        record = parser.take("GRAPH-SHA256", 2);
        if (!valid_hash(record[1])) {
            fail("E_FORMAT", "graph SHA-256 must be 64 lowercase hexadecimal characters");
        }
        data.graph_sha256 = record[1];

        const std::size_t graph_begin = parser.position();
        record = parser.take("NODE-COUNT", 2);
        const std::size_t node_count = bounded_record_count(
            record[1], limits.max_nodes, parser, "node count");
        if (node_count == 0U) {
            fail("E_FORMAT", "at least one node is required");
        }
        data.nodes.reserve(node_count);
        for (std::size_t index = 0; index < node_count; ++index) {
            record = parser.take("NODE", 4);
            require_token(record[1], "node id");
            if (record[2] != "subject" && record[2] != "service" && record[2] != "effect") {
                fail("E_FORMAT", "node kind is invalid");
            }
            if (record[2] == "effect") {
                require_token(record[3], "effect name");
            } else if (record[3] != "-") {
                fail("E_FORMAT", "non-effect nodes must use '-' as the effect field");
            }
            Node node{record[1], record[2], record[3]};
            if (!data.nodes.empty() && !(data.nodes.back().id < node.id)) {
                fail("E_FORMAT", "nodes must be strictly sorted by id");
            }
            data.nodes.push_back(std::move(node));
        }

        record = parser.take("EDGE-COUNT", 2);
        const std::size_t edge_count = bounded_record_count(
            record[1], limits.max_edges, parser, "edge count");
        data.edges.reserve(edge_count);
        std::map<std::string, bool> authority_state;
        for (std::size_t index = 0; index < edge_count; ++index) {
            record = parser.take("EDGE", 5);
            require_token(record[1], "edge source");
            require_token(record[2], "edge target");
            require_token(record[3], "edge authority");
            if (record[4] != "0" && record[4] != "1") {
                fail("E_FORMAT", "edge enabled field must be 0 or 1");
            }
            Edge edge{record[1], record[2], record[3], record[4] == "1"};
            if (!data.edges.empty()) {
                const Edge& previous = data.edges.back();
                if (!(std::tie(previous.source, previous.target, previous.authority)
                      < std::tie(edge.source, edge.target, edge.authority))) {
                    fail("E_FORMAT", "edges must be strictly sorted");
                }
            }
            const auto inserted = authority_state.emplace(edge.authority, edge.enabled);
            if (!inserted.second && inserted.first->second != edge.enabled) {
                fail("E_FORMAT", "all edges sharing an authority must share enabled state");
            }
            data.edges.push_back(std::move(edge));
        }

        record = parser.take("REQUIRED-COUNT", 2);
        const std::size_t required_count = bounded_record_count(
            record[1], limits.max_constraints, parser, "required count");
        data.required.reserve(required_count);
        for (std::size_t index = 0; index < required_count; ++index) {
            record = parser.take("REQUIRED", 3);
            require_token(record[1], "required source");
            require_token(record[2], "required effect");
            Constraint constraint{record[1], record[2]};
            if (!data.required.empty()
                && !(std::tie(data.required.back().source, data.required.back().effect)
                     < std::tie(constraint.source, constraint.effect))) {
                fail("E_FORMAT", "required constraints must be strictly sorted");
            }
            data.required.push_back(std::move(constraint));
        }

        record = parser.take("FORBIDDEN-COUNT", 2);
        const std::size_t forbidden_count = bounded_record_count(
            record[1], limits.max_constraints, parser, "forbidden count");
        data.forbidden.reserve(forbidden_count);
        for (std::size_t index = 0; index < forbidden_count; ++index) {
            record = parser.take("FORBIDDEN", 3);
            require_token(record[1], "forbidden source");
            require_token(record[2], "forbidden effect");
            Constraint constraint{record[1], record[2]};
            if (!data.forbidden.empty()
                && !(std::tie(data.forbidden.back().source, data.forbidden.back().effect)
                     < std::tie(constraint.source, constraint.effect))) {
                fail("E_FORMAT", "forbidden constraints must be strictly sorted");
            }
            data.forbidden.push_back(std::move(constraint));
        }
        const std::size_t graph_end = parser.position();

        record = parser.take("PATH-COUNT", 2);
        const std::size_t path_count = bounded_record_count(
            record[1], limits.max_constraints, parser, "path count");
        if (path_count != data.required.size()) {
            fail("E_FORMAT", "path count must equal required count");
        }
        data.paths.reserve(path_count);
        for (std::size_t index = 0; index < path_count; ++index) {
            record = parser.take_variable("PATH");
            constexpr std::size_t path_prefix_tokens = 4U;
            if (record.size() < 8U) {
                fail("E_FORMAT", "PATH record is too short");
            }
            require_token(record[1], "path source");
            require_token(record[2], "path effect");
            const std::size_t path_nodes = bounded_count(record[3], limits.max_path_nodes, "path node count");
            std::size_t token_cursor = path_prefix_tokens;
            const std::size_t tokens_after_prefix = record.size() - token_cursor;
            if (path_nodes < 2U || path_nodes >= tokens_after_prefix) {
                fail("E_FORMAT", "PATH node count is invalid");
            }
            PathWitness witness;
            witness.source = record[1];
            witness.effect = record[2];
            for (std::size_t item = 0; item < path_nodes; ++item) {
                require_token(record[token_cursor], "path node");
                witness.nodes.push_back(record[token_cursor]);
                ++token_cursor;
            }
            const std::size_t authority_count = bounded_count(
                record[token_cursor], limits.max_path_nodes, "path authority count");
            ++token_cursor;
            const std::size_t authority_tokens = record.size() - token_cursor;
            if (authority_count != path_nodes - 1U
                || authority_count != authority_tokens) {
                fail("E_FORMAT", "PATH authority count is invalid");
            }
            for (std::size_t item = 0; item < authority_count; ++item) {
                require_token(record[token_cursor], "path authority");
                witness.authorities.push_back(record[token_cursor]);
                ++token_cursor;
            }
            if (witness.source != data.required[index].source || witness.effect != data.required[index].effect) {
                fail("E_FORMAT", "PATH records must correspond to required constraints in order");
            }
            data.paths.push_back(std::move(witness));
        }

        record = parser.take("CUT-COUNT", 2);
        const std::size_t cut_count = bounded_record_count(
            record[1], limits.max_constraints, parser, "cut count");
        if (cut_count != data.forbidden.size()) {
            fail("E_FORMAT", "cut count must equal forbidden count");
        }
        data.cuts.reserve(cut_count);
        for (std::size_t index = 0; index < cut_count; ++index) {
            record = parser.take_variable("CUT");
            constexpr std::size_t cut_prefix_tokens = 4U;
            if (record.size() < 6U) {
                fail("E_FORMAT", "CUT record is too short");
            }
            require_token(record[1], "cut source");
            require_token(record[2], "cut effect");
            const std::size_t reachable_count = bounded_count(record[3], limits.max_nodes, "cut reachable count");
            const std::size_t tokens_after_prefix = record.size() - cut_prefix_tokens;
            if (reachable_count == 0U || reachable_count >= tokens_after_prefix) {
                fail("E_FORMAT", "CUT reachable count is invalid");
            }
            CutWitness witness;
            witness.source = record[1];
            witness.effect = record[2];
            for (std::size_t item = 0; item < reachable_count; ++item) {
                require_token(record[cut_prefix_tokens + item], "cut reachable node");
                witness.reachable_nodes.push_back(record[cut_prefix_tokens + item]);
            }
            if (!std::is_sorted(witness.reachable_nodes.begin(), witness.reachable_nodes.end())
                || std::adjacent_find(witness.reachable_nodes.begin(), witness.reachable_nodes.end())
                    != witness.reachable_nodes.end()) {
                fail("E_FORMAT", "CUT reachable nodes must be strictly sorted");
            }
            const std::size_t boundary_count_index = cut_prefix_tokens + reachable_count;
            const std::size_t boundary_count = bounded_count(
                record[boundary_count_index], limits.max_edges, "cut boundary count");
            const std::size_t boundary_tokens =
                record.size() - boundary_count_index - 1U;
            if (boundary_count != boundary_tokens) {
                fail("E_FORMAT", "CUT boundary count is invalid");
            }
            for (std::size_t item = 0; item < boundary_count; ++item) {
                const std::size_t edge_index = bounded_count(
                    record[boundary_count_index + 1U + item], data.edges.size(), "cut edge index");
                if (edge_index >= data.edges.size()) {
                    fail("E_FORMAT", "CUT edge index is out of range");
                }
                witness.boundary_edges.push_back(edge_index);
            }
            if (!std::is_sorted(witness.boundary_edges.begin(), witness.boundary_edges.end())
                || std::adjacent_find(witness.boundary_edges.begin(), witness.boundary_edges.end())
                    != witness.boundary_edges.end()) {
                fail("E_FORMAT", "CUT boundary edges must be strictly sorted");
            }
            if (witness.source != data.forbidden[index].source || witness.effect != data.forbidden[index].effect) {
                fail("E_FORMAT", "CUT records must correspond to forbidden constraints in order");
            }
            data.cuts.push_back(std::move(witness));
        }

        const std::size_t body_end = parser.position();
        record = parser.take("BODY-SHA256", 2);
        if (!valid_hash(record[1])) {
            fail("E_FORMAT", "body SHA-256 must be 64 lowercase hexadecimal characters");
        }
        data.body_sha256 = record[1];
        parser.take("END", 1);
        if (!parser.exhausted()) {
            fail("E_FORMAT", "records after END are not allowed");
        }

        if (sha256(join_lines(lines, graph_begin, graph_end)) != data.graph_sha256) {
            fail("E_GRAPH_DIGEST", "graph SHA-256 binding does not match", 14);
        }
        if (sha256(join_lines(lines, 0, body_end)) != data.body_sha256) {
            fail("E_BODY_DIGEST", "body SHA-256 binding does not match", 14);
        }
        if (sha256(canonical_policy_json(data)) != data.policy_sha256) {
            fail(
                "E_POLICY_DIGEST",
                "policy SHA-256 does not match the canonical certificate semantics",
                14);
        }

        if (!valid_token(bindings.software_version) || !valid_token(bindings.policy_version)
            || !valid_hash(bindings.policy_sha256)) {
            fail("E_BINDING_ARGUMENT", "trusted deployment bindings are malformed", 10);
        }
        if (data.software_version != bindings.software_version
            || data.policy_version != bindings.policy_version) {
            fail("E_VERSION_BINDING", "software or policy version binding does not match", 17);
        }
        if (data.policy_sha256 != bindings.policy_sha256) {
            fail("E_POLICY_DIGEST_BINDING", "policy SHA-256 binding does not match", 14);
        }
        if (data.sequence <= last_accepted_sequence) {
            fail("E_REPLAY", "certificate sequence is not strictly increasing", 16);
        }

        std::map<std::string, std::size_t> node_by_id;
        std::set<std::string> effects;
        for (std::size_t index = 0; index < data.nodes.size(); ++index) {
            node_by_id.emplace(data.nodes[index].id, index);
            if (data.nodes[index].kind == "effect") {
                effects.insert(data.nodes[index].effect);
            }
        }
        for (const auto& edge : data.edges) {
            const auto source = node_by_id.find(edge.source);
            const auto target = node_by_id.find(edge.target);
            if (source == node_by_id.end() || target == node_by_id.end()) {
                fail("E_FORMAT_REFERENCE", "edge endpoint is undefined");
            }
            if (data.nodes[source->second].kind == "effect") {
                fail("E_FORMAT_REFERENCE", "effect nodes must be terminal");
            }
        }
        std::set<std::pair<std::string, std::string>> required_pairs;
        for (const auto& constraint : data.required) {
            const auto source = node_by_id.find(constraint.source);
            if (source == node_by_id.end() || data.nodes[source->second].kind == "effect"
                || effects.count(constraint.effect) == 0U) {
                fail("E_FORMAT_REFERENCE", "required constraint has an undefined or invalid reference");
            }
            required_pairs.emplace(constraint.source, constraint.effect);
        }
        for (const auto& constraint : data.forbidden) {
            const auto source = node_by_id.find(constraint.source);
            if (source == node_by_id.end() || data.nodes[source->second].kind == "effect"
                || effects.count(constraint.effect) == 0U) {
                fail("E_FORMAT_REFERENCE", "forbidden constraint has an undefined or invalid reference");
            }
            if (required_pairs.count({constraint.source, constraint.effect}) != 0U) {
                fail("E_FORMAT_REFERENCE", "a constraint cannot be both required and forbidden");
            }
        }

        const GraphIndex graph = build_graph_index(data);
        for (std::size_t index = 0; index < data.required.size(); ++index) {
            const auto computed = canonical_path(data, graph, data.required[index]);
            if (!computed.has_value()) {
                fail("E_REQUIRED_UNREACHABLE", "a required physical effect is unreachable", 15);
            }
            if (computed->nodes != data.paths[index].nodes
                || computed->authorities != data.paths[index].authorities) {
                fail("E_PATH_WITNESS", "required path witness is not canonical or valid", 15);
            }
        }
        for (std::size_t index = 0; index < data.forbidden.size(); ++index) {
            if (canonical_path(data, graph, data.forbidden[index]).has_value()) {
                fail("E_FORBIDDEN_REACHABLE", "a forbidden physical effect is reachable", 15);
            }
            const auto reached = canonical_reachable(data, graph, data.forbidden[index].source);
            if (reached != data.cuts[index].reachable_nodes) {
                fail("E_CUT_WITNESS", "forbidden reachable-side witness is not canonical", 15);
            }
            const std::set<std::string> reached_set(reached.begin(), reached.end());
            std::vector<std::size_t> boundary;
            for (std::size_t edge_index = 0; edge_index < data.edges.size(); ++edge_index) {
                const Edge& edge = data.edges[edge_index];
                if (reached_set.count(edge.source) != 0U
                    && reached_set.count(edge.target) == 0U && !edge.enabled) {
                    boundary.push_back(edge_index);
                }
            }
            if (boundary != data.cuts[index].boundary_edges) {
                fail("E_CUT_WITNESS", "forbidden boundary witness is not canonical", 15);
            }
        }

        Decision decision;
        decision.allowed = true;
        decision.exit_code = 0;
        decision.code = "ALLOW";
        decision.message = "certificate accepted";
        decision.policy_id = data.policy_id;
        decision.software_version = data.software_version;
        decision.policy_version = data.policy_version;
        decision.policy_sha256 = data.policy_sha256;
        decision.sequence = data.sequence;
        return decision;
    } catch (const Failure& failure) {
        return reject(data, failure);
    } catch (const std::exception&) {
        return reject(data, Failure{"E_INTERNAL", "unexpected checker failure", 19});
    }
}

std::string decision_json(const Decision& decision) {
    std::ostringstream output;
    output << "{\"allowed\":" << (decision.allowed ? "true" : "false")
           << ",\"code\":\"" << json_escape(decision.code) << "\""
           << ",\"decision\":\"" << (decision.allowed ? "allow" : "deny") << "\""
           << ",\"message\":\"" << json_escape(decision.message) << "\"";
    if (!decision.policy_id.empty()) {
        output << ",\"policy_id\":\"" << json_escape(decision.policy_id) << "\"";
    }
    if (!decision.policy_sha256.empty()) {
        output << ",\"policy_sha256\":\"" << json_escape(decision.policy_sha256) << "\"";
    }
    if (!decision.policy_version.empty()) {
        output << ",\"policy_version\":\"" << json_escape(decision.policy_version) << "\"";
    }
    if (decision.sequence != 0U) {
        output << ",\"sequence\":" << decision.sequence;
    }
    if (!decision.software_version.empty()) {
        output << ",\"software_version\":\"" << json_escape(decision.software_version) << "\"";
    }
    output << '}';
    return output.str();
}

}  // namespace authority_checker

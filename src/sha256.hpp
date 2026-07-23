#ifndef AUTHORITY_CHECKER_SHA256_HPP
#define AUTHORITY_CHECKER_SHA256_HPP

#include <string>
#include <string_view>

namespace authority_checker {

std::string sha256(std::string_view input);

}  // namespace authority_checker

#endif


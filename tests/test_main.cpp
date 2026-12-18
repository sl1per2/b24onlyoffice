// SPDX-License-Identifier: Apache-2.0
#include "TestHarness.h"

#include <iostream>

namespace contour_test {

std::vector<Case>& registry() {
    static std::vector<Case> cases;
    return cases;
}

Registrar::Registrar(const char* name, Fn fn) { registry().push_back(Case{name, fn}); }

int runAll() {
    size_t passed = 0;
    size_t failed = 0;
    for (const auto& testCase : registry()) {
        try {
            testCase.fn();
            ++passed;
            std::cout << "  ok   " << testCase.name << "\n";
        } catch (const Failure& failure) {
            ++failed;
            std::cout << "  FAIL " << testCase.name << "\n       " << failure.what() << "\n";
        } catch (const std::exception& error) {
            ++failed;
            std::cout << "  FAIL " << testCase.name << "\n       unexpected exception: " << error.what()
                      << "\n";
        }
    }
    std::cout << "\nитого: " << passed << " успешно, " << failed << " провалено из " << registry().size()
              << "\n";
    return failed == 0 ? 0 : 1;
}

}  // namespace contour_test

int main() { return contour_test::runAll(); }

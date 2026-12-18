// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "contour/core/Result.h"

namespace contour::util {

// --- кодирования ----------------------------------------------------------
std::string base64Encode(std::span<const uint8_t> data);
Result<std::vector<uint8_t>> base64Decode(std::string_view text);

std::string hexEncode(std::span<const uint8_t> data);
Result<std::vector<uint8_t>> hexDecode(std::string_view text);

// --- время ----------------------------------------------------------------
using TimePoint = std::chrono::system_clock::time_point;

std::string iso8601(TimePoint tp);
std::string iso8601Now();
Result<TimePoint> parseIso8601(std::string_view text);

// --- идентификаторы -------------------------------------------------------
// v4 UUID. Для идентификаторов, НЕ для криптографических нужд.
std::string uuidV4();

// --- файлы ----------------------------------------------------------------
Result<std::string> readFile(const std::filesystem::path& path);
Status writeFile(const std::filesystem::path& path, std::string_view content);
// Атомарная запись: временный файл + rename (важно для журнала и спула).
Status writeFileAtomic(const std::filesystem::path& path, std::string_view content);
Status ensureDir(const std::filesystem::path& path);
std::vector<std::filesystem::path> listFilesSorted(const std::filesystem::path& dir,
                                                   std::string_view suffix = ".json");

std::string hostname();

}  // namespace contour::util

namespace contour::log {

enum class Level { Debug = 0, Info = 1, Warn = 2, Error = 3 };

void setLevel(Level level);
Level level();
void write(Level level, const std::string& message);

inline void debug(const std::string& m) { write(Level::Debug, m); }
inline void info(const std::string& m) { write(Level::Info, m); }
inline void warn(const std::string& m) { write(Level::Warn, m); }
inline void error(const std::string& m) { write(Level::Error, m); }

}  // namespace contour::log

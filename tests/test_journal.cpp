// SPDX-License-Identifier: Apache-2.0
#include <sstream>

#include "TestHarness.h"
#include "contour/agent/Journal.h"
#include "contour/core/Util.h"
#include "contour/crypto/Crypto.h"

namespace {

struct TempJournal {
    std::filesystem::path dir;

    TempJournal() {
        dir = std::filesystem::temp_directory_path() / ("contour-journal-" + contour::util::uuidV4());
        std::filesystem::create_directories(dir);
    }
    ~TempJournal() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::filesystem::path path() const { return dir / "journal.jsonl"; }
};

}  // namespace

TEST(journal_appends_and_verifies_chain) {
    TempJournal temp;
    contour::agent::Journal journal(temp.path(), *contour::crypto::crypto());
    CHECK_OK(journal.open());
    CHECK_EQ(journal.lastSeq(), 0u);

    contour::json::Value payload = contour::json::Value::object();
    payload.set("job_id", contour::json::Value(std::string("job-1")));
    payload.set("job_seq", contour::json::Value(static_cast<int64_t>(7)));
    CHECK_OK(journal.append("job_accepted", payload));
    CHECK_OK(journal.append("job_completed", contour::json::Value::object()));
    CHECK_OK(journal.append("inventory_collected", contour::json::Value::object()));

    CHECK_EQ(journal.lastSeq(), 3u);
    CHECK_EQ(journal.lastJobSeq(), 7u);
    CHECK(journal.hasJob("job-1"));
    CHECK(!journal.hasJob("job-2"));
    CHECK_OK(journal.verifyChain());
}

TEST(journal_survives_reopen_and_keeps_state) {
    TempJournal temp;
    {
        contour::agent::Journal journal(temp.path(), *contour::crypto::crypto());
        CHECK_OK(journal.open());
        contour::json::Value payload = contour::json::Value::object();
        payload.set("job_id", contour::json::Value(std::string("job-42")));
        payload.set("job_seq", contour::json::Value(static_cast<int64_t>(42)));
        CHECK_OK(journal.append("job_accepted", payload));
    }
    contour::agent::Journal reopened(temp.path(), *contour::crypto::crypto());
    CHECK_OK(reopened.open());
    CHECK_EQ(reopened.lastSeq(), 1u);
    CHECK_EQ(reopened.lastJobSeq(), 42u);
    CHECK(reopened.hasJob("job-42"));
    CHECK_OK(reopened.verifyChain());
}

TEST(journal_detects_tampering) {
    TempJournal temp;
    {
        contour::agent::Journal journal(temp.path(), *contour::crypto::crypto());
        CHECK_OK(journal.open());
        CHECK_OK(journal.append("job_accepted", contour::json::Value::object()));
    }
    // Подменяем содержимое записи, не трогая хэш.
    auto content = contour::util::readFile(temp.path());
    CHECK_OK(content);
    std::string tampered = content.value();
    const auto pos = tampered.find("\"job_accepted\"");
    CHECK(pos != std::string::npos);
    tampered.replace(pos, std::string("\"job_accepted\"").size(), "\"job_forged__\"");
    CHECK_OK(contour::util::writeFile(temp.path(), tampered));

    contour::agent::Journal journal(temp.path(), *contour::crypto::crypto());
    auto opened = journal.open();
    CHECK_ERR(opened, contour::ErrorCode::ParseError);
}

TEST(journal_detects_broken_sequence) {
    TempJournal temp;
    {
        contour::agent::Journal journal(temp.path(), *contour::crypto::crypto());
        CHECK_OK(journal.open());
        CHECK_OK(journal.append("a", contour::json::Value::object()));
        CHECK_OK(journal.append("b", contour::json::Value::object()));
    }
    auto content = contour::util::readFile(temp.path());
    CHECK_OK(content);
    std::istringstream stream(content.value());
    std::string first;
    std::string second;
    std::getline(stream, first);
    std::getline(stream, second);
    // Удаляем первую запись: цепочка рвётся на второй.
    CHECK_OK(contour::util::writeFile(temp.path(), second + "\n"));

    contour::agent::Journal journal(temp.path(), *contour::crypto::crypto());
    CHECK_ERR(journal.open(), contour::ErrorCode::ParseError);
}

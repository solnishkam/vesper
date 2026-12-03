#pragma once
#include "common.h"
#include "../vendor/sqlite3.h"

namespace vsp::db {

struct Cell {
    int         type = SQLITE_NULL;
    i64         num  = 0;
    std::string text;
    Byte        blob;

    bool is_null()   const { return type == SQLITE_NULL; }
    bool is_blob()   const { return type == SQLITE_BLOB; }
    bool is_text()   const { return type == SQLITE_TEXT; }

    std::string as_text() const {
        if (type == SQLITE_TEXT) return text;
        if (type == SQLITE_BLOB) return std::string(blob.begin(), blob.end());
        if (type == SQLITE_INTEGER) return std::to_string(num);
        return {};
    }
};

using Row = std::vector<Cell>;

// Read-only wrapper. Files are always opened through a private temp copy, so the
// browser may hold whatever locks it likes.
class Db {
public:
    Db() = default;
    ~Db() { close(); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;

    bool open(const std::wstring& path) {
        close();
        if (sqlite3_open16(path.c_str(), &db_) != SQLITE_OK) { close(); return false; }
        sqlite3_busy_timeout(db_, 4000);
        return true;
    }

    void close() {
        if (db_) { sqlite3_close_v2(db_); db_ = nullptr; }
    }

    bool alive() const { return db_ != nullptr; }

    // Collects up to maxRows. Returns false on prepare or step error.
    bool rows(const char* sql, std::vector<Row>& out, size_t maxRows) {
        if (!db_) return false;

        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) return false;

        int cols = sqlite3_column_count(st);
        bool ok = true;
        size_t taken = 0;

        while (taken < maxRows) {
            int rc = sqlite3_step(st);
            if (rc == SQLITE_DONE) break;
            if (rc != SQLITE_ROW) { ok = false; break; }

            Row row;
            row.reserve((size_t)cols);
            for (int c = 0; c < cols; ++c) {
                Cell cell;
                cell.type = sqlite3_column_type(st, c);
                switch (cell.type) {
                case SQLITE_INTEGER: cell.num = sqlite3_column_int64(st, c); break;
                case SQLITE_FLOAT:   cell.num = (i64)sqlite3_column_double(st, c); break;
                case SQLITE_TEXT: {
                    auto* p = sqlite3_column_text(st, c);
                    int n = sqlite3_column_bytes(st, c);
                    if (p && n > 0) cell.text.assign((const char*)p, (size_t)n);
                    break;
                }
                case SQLITE_BLOB: {
                    auto* p = (const u8*)sqlite3_column_blob(st, c);
                    int n = sqlite3_column_bytes(st, c);
                    if (p && n > 0) cell.blob.assign(p, p + n);
                    break;
                }
                default: break;
                }
                row.push_back(std::move(cell));
            }
            out.push_back(std::move(row));
            ++taken;
        }
        sqlite3_finalize(st);
        return ok;
    }

    // Single scalar as text, empty when absent.
    std::string scalar(const char* sql) {
        std::vector<Row> r;
        if (!rows(sql, r, 1) || r.empty() || r[0].empty()) return {};
        return r[0][0].as_text();
    }

private:
    sqlite3* db_ = nullptr;
};

} // namespace vsp::db
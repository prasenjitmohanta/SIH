# ECDAT — Enterprise Cryptographic Discovery & Analysis Tool
## Master Technical Specification & C++/Qt Implementation Guide
**SIH 2026 | Problem ID: SIH26164 | NTRO | Blockchain & Cybersecurity**

---

> [!IMPORTANT]
> This document is the single authoritative reference for building ECDAT entirely in **C++20** with a **Qt 6** desktop UI. Every section maps directly to a hackathon phase and contains complete class designs, code snippets, build steps, and verification checklists.

---

## Table of Contents
1. [Project Architecture Overview](#1-project-architecture-overview)
2. [Repository Structure](#2-repository-structure)
3. [Dependencies & Build Environment Setup](#3-dependencies--build-environment-setup)
4. [Engine 1 — Multi-Target Scanner](#4-engine-1--multi-target-scanner)
   - 4.1 Source Code AST Scanner (C++)
   - 4.2 Binary Scanner (YARA + Capstone)
   - 4.3 Config / Certificate Scanner
5. [Engine 2 — CBOM & Mosca Risk Calculator](#5-engine-2--cbom--mosca-risk-calculator)
   - 5.1 CryptoFinding Data Model
   - 5.2 CycloneDX CBOM JSON Generator
   - 5.3 Mosca's Theorem Engine
6. [Engine 3 — PQC Recommendation Engine](#6-engine-3--pqc-recommendation-engine)
7. [Qt Desktop UI — Complete Design](#7-qt-desktop-ui--complete-design)
   - 7.1 Main Window Layout
   - 7.2 Scan Configuration Panel
   - 7.3 Live Progress & Log Panel
   - 7.4 CBOM Inventory Table
   - 7.5 Risk Dashboard (Gauge + Heatmap)
   - 7.6 Report Export (JSON + PDF)
8. [CMake Build System](#8-cmake-build-system)
9. [36-Hour Hackathon Execution Plan](#9-36-hour-hackathon-execution-plan)
10. [Test Repository — Synthetic Vulnerable Codebase](#10-test-repository--synthetic-vulnerable-codebase)
11. [Verification & Demo Checklist](#11-verification--demo-checklist)

---

## 1. Project Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         ECDAT Qt Desktop App                           │
│  ┌──────────────┐  ┌────────────────────┐  ┌──────────────────────┐   │
│  │  Scan Config │  │  Live Log/Progress │  │  Risk Dashboard UI   │   │
│  │  Panel (Qt)  │  │  (QListWidget)     │  │  (Qt Custom Widget)  │   │
│  └──────┬───────┘  └────────┬───────────┘  └──────────────────────┘   │
│         └──────────────┬────┘                                          │
│                        │ QThread worker signals                        │
│         ┌──────────────▼─────────────────────────────────────────┐    │
│         │                  ScanOrchestrator (C++ Core)            │    │
│         │  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐  │    │
│         │  │SourceScanner│  │BinaryScanner │  │ ConfigScanner │  │    │
│         │  │ (regex/AST) │  │(YARA+Capstone│  │(X.509/Docker) │  │    │
│         │  └──────┬──────┘  └──────┬───────┘  └───────┬───────┘  │    │
│         └─────────┼────────────────┼──────────────────┼───────────┘    │
│                   └────────────────┼──────────────────┘                │
│                                    ▼                                   │
│         ┌───────────────────────────────────────────────────────┐      │
│         │           CryptoFindingAggregator                     │      │
│         │  • Deduplication  • Risk Classification               │      │
│         │  • CycloneDX CBOM Builder  • Mosca Calculator        │      │
│         │  • PQC Recommendation Engine                          │      │
│         └────────────────────────┬──────────────────────────────┘      │
│                                  ▼                                      │
│         ┌───────────────────────────────────────────────────────┐      │
│         │        Report Exporter (JSON / PDF / HTML)            │      │
│         └───────────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────┘
```

### Design Principles
| Principle | How It's Applied |
|---|---|
| **Single Responsibility** | Each engine is an independent C++ class with a pure interface |
| **Thread Safety** | All scanning runs in `QThread` workers; results emitted via Qt signals |
| **Zero External Python** | Pure C++20 — no Python bridge, no subprocess calls |
| **Extensibility** | New scanners implement `IScanner` interface; plugged into orchestrator |
| **Standards Compliance** | CBOM output matches CycloneDX v1.5 JSON schema exactly |

---

## 2. Repository Structure

```
ECDAT/
├── CMakeLists.txt                  ← Top-level CMake
├── vcpkg.json                      ← Dependency manifest (vcpkg)
├── README.md
│
├── core/                           ← Pure C++ scanning engines (no Qt)
│   ├── include/
│   │   ├── IScanner.h              ← Abstract scanner interface
│   │   ├── CryptoFinding.h         ← Core data model
│   │   ├── ScanOrchestrator.h
│   │   ├── SourceCodeScanner.h
│   │   ├── BinaryScanner.h
│   │   ├── ConfigScanner.h
│   │   ├── CbomBuilder.h
│   │   ├── MoscaEngine.h
│   │   └── PqcRecommendationEngine.h
│   └── src/
│       ├── ScanOrchestrator.cpp
│       ├── SourceCodeScanner.cpp
│       ├── BinaryScanner.cpp
│       ├── ConfigScanner.cpp
│       ├── CbomBuilder.cpp
│       ├── MoscaEngine.cpp
│       └── PqcRecommendationEngine.cpp
│
├── ui/                             ← Qt6 UI layer
│   ├── include/
│   │   ├── MainWindow.h
│   │   ├── ScanWorker.h            ← QThread wrapper for core
│   │   ├── RiskGaugeWidget.h       ← Custom QPainter gauge
│   │   ├── CbomTableModel.h        ← QAbstractTableModel for CBOM
│   │   ├── HeatmapWidget.h
│   │   └── ReportExporter.h
│   ├── src/
│   │   ├── main.cpp
│   │   ├── MainWindow.cpp
│   │   ├── ScanWorker.cpp
│   │   ├── RiskGaugeWidget.cpp
│   │   ├── CbomTableModel.cpp
│   │   ├── HeatmapWidget.cpp
│   │   └── ReportExporter.cpp
│   └── resources/
│       ├── app.qrc
│       ├── icons/
│       └── styles/ecdat_dark.qss   ← Dark theme stylesheet
│
├── yara_rules/                     ← YARA signature files
│   ├── aes_sbox.yar
│   ├── rsa_patterns.yar
│   ├── tls_strings.yar
│   └── openssl_signatures.yar
│
├── tests/                          ← Unit tests (Catch2)
│   ├── test_source_scanner.cpp
│   ├── test_mosca_engine.cpp
│   └── test_cbom_builder.cpp
│
└── test_targets/                   ← Synthetic vulnerable repos for demo
    ├── vulnerable_cpp/
    ├── vulnerable_python/
    ├── vulnerable_java/
    └── sample_binary/
```

---

## 3. Dependencies & Build Environment Setup

### 3.1 Required Tools

| Tool | Version | Purpose |
|---|---|---|
| **CMake** | ≥ 3.25 | Build system |
| **vcpkg** | latest | C++ package manager |
| **Qt** | 6.6+ | Desktop UI framework |
| **GCC / Clang / MSVC** | C++20 support | Compiler |
| **YARA** | 4.x | Binary pattern matching |
| **Capstone** | 5.x | Multi-arch disassembly |
| **nlohmann/json** | 3.11+ | JSON serialization (CBOM) |
| **OpenSSL** | 3.x | X.509 certificate parsing |
| **libmagic** | latest | File type detection |
| **Catch2** | 3.x | Unit testing |
| **libharu / QPrinter** | — | PDF generation (use Qt's `QPrinter`) |

### 3.2 Step-by-Step Environment Setup

#### Step 1 — Install vcpkg
```bash
git clone https://github.com/microsoft/vcpkg.git ~/vcpkg
cd ~/vcpkg
./bootstrap-vcpkg.sh          # Linux/macOS
# .\bootstrap-vcpkg.bat       # Windows
```

#### Step 2 — Create `vcpkg.json` in project root
```json
{
  "name": "ecdat",
  "version": "1.0.0",
  "dependencies": [
    "yara",
    "capstone",
    "nlohmann-json",
    "openssl",
    "libmagic",
    "catch2",
    "zlib"
  ]
}
```

#### Step 3 — Install Qt 6
```bash
# Using Qt Online Installer (recommended):
# Download from https://www.qt.io/download
# Select: Qt 6.6.x → Desktop → GCC 64-bit (Linux) / MSVC 2022 (Windows)

# Or via package manager:
# Ubuntu:  sudo apt install qt6-base-dev qt6-charts-dev qt6-svg-dev
# macOS:   brew install qt@6
# Windows: Use Qt Installer
```

#### Step 4 — Configure and Build
```bash
cd ECDAT
cmake -B build \
  -DCMAKE_TOOLCHAIN_FILE=~/vcpkg/scripts/buildsystems/vcpkg.cmake \
  -DCMAKE_PREFIX_PATH=/path/to/Qt/6.6.x/gcc_64 \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 8
```

---

## 4. Engine 1 — Multi-Target Scanner

### 4.1 Core Data Model — `CryptoFinding.h`

This struct is the universal output of every scanner. Design it first — everything else depends on it.

```cpp
// core/include/CryptoFinding.h
#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace ecdat {

enum class RiskLevel { SAFE, MODERATE, CRITICAL };
enum class FindingType {
    ALGORITHM_USAGE,   // e.g. RSA_ENCRYPT call in source
    KEY_MATERIAL,      // hardcoded key/certificate
    PROTOCOL_CONFIG,   // TLS 1.0 configured
    LIBRARY_IMPORT,    // import of weak library
    BINARY_SIGNATURE   // YARA/Capstone match in binary
};
enum class QuantumThreat {
    BROKEN_BY_SHORS,    // RSA, ECC, DH, DSA
    WEAKENED_BY_GROVERS,// AES-128, SHA-1, MD5
    QUANTUM_SAFE,       // AES-256, SHA-512, PQC
    UNKNOWN
};

struct CryptoFinding {
    // --- Identity ---
    std::string id;              // UUID v4
    FindingType type;

    // --- Location ---
    std::string filePath;
    uint64_t    lineNumber{0};   // 0 for binary findings
    uint64_t    offset{0};       // byte offset for binary

    // --- Cryptographic Details ---
    std::string algorithmName;   // "RSA", "AES-128-CBC", "MD5"
    std::string algorithmFamily; // "Asymmetric", "Symmetric", "Hash"
    int         keyLength{0};    // bits; 0 if not applicable
    std::string mode;            // "ECB", "CBC", "GCM" etc.
    std::string provider;        // "OpenSSL", "BouncyCastle", "stdlib"

    // --- Risk ---
    RiskLevel    riskLevel{RiskLevel::MODERATE};
    QuantumThreat quantumThreat{QuantumThreat::UNKNOWN};
    std::string  cweId;          // e.g. "CWE-327"
    std::string  cvssScore;      // e.g. "9.8"

    // --- PQC Recommendation ---
    std::string pqcReplacement;  // "ML-KEM-768 (Kyber)"
    std::string migrationNote;

    // --- Raw Evidence ---
    std::string matchedSnippet;  // code line or hex bytes
    std::string scannerSource;   // "SourceScanner", "BinaryScanner"
};

using FindingList = std::vector<CryptoFinding>;

} // namespace ecdat
```

---

### 4.2 Abstract Scanner Interface — `IScanner.h`

```cpp
// core/include/IScanner.h
#pragma once
#include "CryptoFinding.h"
#include <filesystem>
#include <functional>

namespace ecdat {

// Progress callback: (currentFile, totalFiles, message)
using ProgressCallback = std::function<void(int, int, const std::string&)>;

class IScanner {
public:
    virtual ~IScanner() = default;

    // Scan a single file. Returns findings.
    virtual FindingList scanFile(const std::filesystem::path& path) = 0;

    // Scan a directory recursively. Calls progressCb for each file.
    virtual FindingList scanDirectory(
        const std::filesystem::path& dir,
        ProgressCallback progressCb = nullptr
    );

    // Human-readable name for logging
    virtual std::string name() const = 0;
};

} // namespace ecdat
```

---

### 4.3 Source Code Scanner

This scanner uses **regex pattern matching** over raw source text plus a lightweight token-based approach for C/C++ `#include` and function-call detection.

#### 4.3.1 Pattern Database Design

```cpp
// core/include/SourceCodeScanner.h
#pragma once
#include "IScanner.h"
#include <regex>
#include <unordered_map>

namespace ecdat {

struct CryptoPattern {
    std::string     patternName;     // "RSA_KEYGEN_CALL"
    std::regex      regex;           // compiled pattern
    RiskLevel       riskLevel;
    QuantumThreat   quantumThreat;
    std::string     algorithmName;
    std::string     algorithmFamily;
    int             keyLength;       // 0 = unknown/variable
    std::string     cweId;
    std::string     pqcReplacement;
};

class SourceCodeScanner : public IScanner {
public:
    SourceCodeScanner();
    FindingList scanFile(const std::filesystem::path& path) override;
    std::string name() const override { return "SourceCodeScanner"; }

private:
    std::vector<CryptoPattern> m_patterns;
    void loadPatterns();

    // Language-specific helpers
    FindingList scanCpp(const std::string& content, const std::filesystem::path& path);
    FindingList scanPython(const std::string& content, const std::filesystem::path& path);
    FindingList scanJava(const std::string& content, const std::filesystem::path& path);
    FindingList scanGo(const std::string& content, const std::filesystem::path& path);

    std::string generateId() const;
    std::string extractSnippet(const std::string& content, size_t lineNum, int context=0) const;
};

} // namespace ecdat
```

#### 4.3.2 Complete Pattern List

```cpp
// core/src/SourceCodeScanner.cpp  — loadPatterns()

void SourceCodeScanner::loadPatterns() {

    // ═══════════════════════════════════════════════════════════
    // C / C++ PATTERNS
    // ═══════════════════════════════════════════════════════════
    m_patterns.push_back({
        "CPP_RSA_GENERATE",
        std::regex(R"(RSA_generate_key(?:_ex)?\s*\()"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "RSA", "Asymmetric", 0, "CWE-327",
        "ML-KEM-768 (Kyber) or ML-DSA-65 (Dilithium)"
    });
    m_patterns.push_back({
        "CPP_RSA_INCLUDE",
        std::regex(R"(#include\s*[<"]openssl/rsa\.h[>"])"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "RSA", "Asymmetric", 0, "CWE-327",
        "ML-KEM-768 (Kyber)"
    });
    m_patterns.push_back({
        "CPP_ECDH_INCLUDE",
        std::regex(R"(#include\s*[<"]openssl/ec(?:_key)?\.h[>"])"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "ECDH/ECDSA", "Asymmetric-ECC", 0, "CWE-327",
        "ML-KEM-768 (Kyber) for KEM, ML-DSA-65 for signatures"
    });
    m_patterns.push_back({
        "CPP_DES_EVP",
        std::regex(R"(EVP_des_(?:ede3_)?(?:cbc|ecb|cfb|ofb)\s*\(\s*\))"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "DES/3DES", "Symmetric", 56, "CWE-327",
        "AES-256-GCM"
    });
    m_patterns.push_back({
        "CPP_MD5",
        std::regex(R"(\bMD5\s*\(|\bMD5_Init\s*\()"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "MD5", "Hash", 128, "CWE-328",
        "SHA-3-256 or BLAKE3"
    });
    m_patterns.push_back({
        "CPP_SHA1",
        std::regex(R"(\bSHA1\s*\(|\bSHA_Init\s*\()"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "SHA-1", "Hash", 160, "CWE-328",
        "SHA-256 or SHA-3-256"
    });
    m_patterns.push_back({
        "CPP_AES128_EVP",
        std::regex(R"(EVP_aes_128_(?:cbc|ecb|cfb|gcm|ctr)\s*\(\s*\))"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "AES-128", "Symmetric", 128, "CWE-327",
        "AES-256-GCM (upgrade key size)"
    });
    m_patterns.push_back({
        "CPP_AES256_EVP",
        std::regex(R"(EVP_aes_256_(?:cbc|ecb|cfb|gcm|ctr)\s*\(\s*\))"),
        RiskLevel::SAFE, QuantumThreat::QUANTUM_SAFE,
        "AES-256", "Symmetric", 256, "",
        "Already quantum-safe"
    });
    m_patterns.push_back({
        "CPP_HARDCODED_KEY",
        // Detects hex strings ≥ 32 chars that look like keys
        std::regex(R"((?:const\s+(?:char|uint8_t|unsigned\s+char)\s*[\w\s*]+\s*=\s*")[0-9a-fA-F]{32,}(?:"))"),
        RiskLevel::CRITICAL, QuantumThreat::UNKNOWN,
        "Hardcoded Key Material", "Key", 0, "CWE-321",
        "Use HSM or secure key vault"
    });

    // ═══════════════════════════════════════════════════════════
    // PYTHON PATTERNS
    // ═══════════════════════════════════════════════════════════
    m_patterns.push_back({
        "PY_HASHLIB_MD5",
        std::regex(R"(hashlib\.md5\s*\()"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "MD5", "Hash", 128, "CWE-328",
        "hashlib.sha3_256()"
    });
    m_patterns.push_back({
        "PY_HASHLIB_SHA1",
        std::regex(R"(hashlib\.sha1\s*\()"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "SHA-1", "Hash", 160, "CWE-328",
        "hashlib.sha256() or hashlib.sha3_256()"
    });
    m_patterns.push_back({
        "PY_CRYPTO_RSA_IMPORT",
        std::regex(R"(from\s+Crypto(?:dome)?\.(?:PublicKey|Signature)\s+import\s+RSA)"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "RSA", "Asymmetric", 0, "CWE-327",
        "ML-DSA-65 (Dilithium) via liboqs"
    });
    m_patterns.push_back({
        "PY_CRYPTO_ARC4",
        std::regex(R"(from\s+Crypto\.Cipher\s+import\s+ARC4)"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "RC4", "Stream Cipher", 0, "CWE-327",
        "ChaCha20-Poly1305 or AES-256-GCM"
    });
    m_patterns.push_back({
        "PY_CRYPTO_DES",
        std::regex(R"(from\s+Crypto\.Cipher\s+import\s+(?:DES|DES3))"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "DES/3DES", "Symmetric", 56, "CWE-327",
        "AES-256-GCM"
    });
    m_patterns.push_back({
        "PY_CRYPTO_AES",
        std::regex(R"(from\s+Crypto\.Cipher\s+import\s+AES)"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "AES (key size unknown)", "Symmetric", 0, "CWE-327",
        "Verify key size is 256-bit; use AES-256-GCM mode"
    });
    m_patterns.push_back({
        "PY_SSL_TLSV1",
        std::regex(R"(ssl\.PROTOCOL_TLSv1(?:_1)?\b)"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "TLS 1.0/1.1", "Protocol", 0, "CWE-326",
        "TLS 1.3 with PQC hybrid key exchange (X25519+Kyber)"
    });

    // ═══════════════════════════════════════════════════════════
    // JAVA PATTERNS
    // ═══════════════════════════════════════════════════════════
    m_patterns.push_back({
        "JAVA_CIPHER_RSA_ECB",
        std::regex(R"(Cipher\.getInstance\s*\(\s*"RSA(?:/ECB/PKCS1Padding)?")"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "RSA/ECB/PKCS1", "Asymmetric", 0, "CWE-327",
        "ML-KEM-768 (Kyber) via Bouncy Castle PQC"
    });
    m_patterns.push_back({
        "JAVA_KEYPAIR_EC",
        std::regex(R"(KeyPairGenerator\.getInstance\s*\(\s*"EC")"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "ECDSA", "Asymmetric-ECC", 0, "CWE-327",
        "ML-DSA-65 (Dilithium)"
    });
    m_patterns.push_back({
        "JAVA_MD_MD5",
        std::regex(R"(MessageDigest\.getInstance\s*\(\s*"MD5")"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "MD5", "Hash", 128, "CWE-328",
        "SHA-3-256"
    });
    m_patterns.push_back({
        "JAVA_MD_SHA1",
        std::regex(R"(MessageDigest\.getInstance\s*\(\s*"SHA-?1")"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "SHA-1", "Hash", 160, "CWE-328",
        "SHA-256 or SHA3-256"
    });
    m_patterns.push_back({
        "JAVA_DES_CIPHER",
        std::regex(R"(Cipher\.getInstance\s*\(\s*"(?:DES|DESede)/)"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "DES/3DES", "Symmetric", 56, "CWE-327",
        "AES-256-GCM"
    });

    // ═══════════════════════════════════════════════════════════
    // GO PATTERNS
    // ═══════════════════════════════════════════════════════════
    m_patterns.push_back({
        "GO_CRYPTO_MD5",
        std::regex(R"(\"crypto/md5\")"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "MD5", "Hash", 128, "CWE-328",
        "\"crypto/sha256\" or \"golang.org/x/crypto/sha3\""
    });
    m_patterns.push_back({
        "GO_CRYPTO_SHA1",
        std::regex(R"(\"crypto/sha1\")"),
        RiskLevel::MODERATE, QuantumThreat::WEAKENED_BY_GROVERS,
        "SHA-1", "Hash", 160, "CWE-328",
        "\"crypto/sha256\""
    });
    m_patterns.push_back({
        "GO_RSA_IMPORT",
        std::regex(R"(\"crypto/rsa\")"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "RSA", "Asymmetric", 0, "CWE-327",
        "github.com/open-quantum-safe/liboqs-go ML-KEM"
    });
    m_patterns.push_back({
        "GO_ECDSA_IMPORT",
        std::regex(R"(\"crypto/ecdsa\")"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "ECDSA", "Asymmetric-ECC", 0, "CWE-327",
        "ML-DSA-65 (Dilithium)"
    });
    m_patterns.push_back({
        "GO_DES_IMPORT",
        std::regex(R"(\"crypto/des\")"),
        RiskLevel::CRITICAL, QuantumThreat::BROKEN_BY_SHORS,
        "DES", "Symmetric", 56, "CWE-327",
        "AES-256-GCM via \"crypto/aes\" + \"crypto/cipher\""
    });
}
```

#### 4.3.3 Scanner Implementation

```cpp
// core/src/SourceCodeScanner.cpp

FindingList SourceCodeScanner::scanFile(const std::filesystem::path& path) {
    // 1. Read entire file
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return {};
    std::string content((std::istreambuf_iterator<char>(file)),
                         std::istreambuf_iterator<char>());

    FindingList findings;

    // 2. Split into lines for line-number reporting
    std::vector<std::string> lines;
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        lines.push_back(line);
    }

    // 3. Apply every pattern
    for (const auto& pattern : m_patterns) {
        for (size_t i = 0; i < lines.size(); ++i) {
            if (std::regex_search(lines[i], pattern.regex)) {
                CryptoFinding f;
                f.id              = generateId();
                f.type            = FindingType::ALGORITHM_USAGE;
                f.filePath        = path.string();
                f.lineNumber      = static_cast<uint64_t>(i + 1);
                f.algorithmName   = pattern.algorithmName;
                f.algorithmFamily = pattern.algorithmFamily;
                f.keyLength       = pattern.keyLength;
                f.riskLevel       = pattern.riskLevel;
                f.quantumThreat   = pattern.quantumThreat;
                f.cweId           = pattern.cweId;
                f.pqcReplacement  = pattern.pqcReplacement;
                f.matchedSnippet  = lines[i];
                f.scannerSource   = "SourceCodeScanner";
                findings.push_back(std::move(f));
            }
        }
    }
    return findings;
}
```

---

### 4.4 Binary Scanner (YARA + Capstone)

#### 4.4.1 YARA Rule Files

**`yara_rules/aes_sbox.yar`**
```yara
rule Detect_AES_SBox_Forward {
    meta:
        description = "Detects AES Forward S-Box — indicates compiled AES usage"
        severity     = "MODERATE"
        quantum      = "WEAKENED_BY_GROVERS"
        pqc_action   = "Verify key size; upgrade to AES-256 if 128-bit"
    strings:
        $aes_sbox_fwd = {
            63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76
            CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0
        }
    condition:
        $aes_sbox_fwd
}

rule Detect_AES_SBox_Inverse {
    meta:
        description = "Detects AES Inverse S-Box"
        severity     = "MODERATE"
    strings:
        $aes_sbox_inv = {
            52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB
        }
    condition:
        $aes_sbox_inv
}
```

**`yara_rules/rsa_patterns.yar`**
```yara
rule Detect_RSA_PKCS1_Magic {
    meta:
        description = "Detects RSA PKCS#1 private key PEM header"
        severity     = "CRITICAL"
        quantum      = "BROKEN_BY_SHORS"
    strings:
        $pem_rsa_priv = "-----BEGIN RSA PRIVATE KEY-----"
        $pem_priv_key = "-----BEGIN PRIVATE KEY-----"
        $pem_ec_priv  = "-----BEGIN EC PRIVATE KEY-----"
    condition:
        any of them
}

rule Detect_OpenSSL_LibVersion_String {
    meta:
        description = "Detects OpenSSL version string — confirms library linkage"
        severity     = "INFO"
    strings:
        $ssl_ver1 = "OpenSSL 1." ascii
        $ssl_ver3 = "OpenSSL 3." ascii
        $ssl_ver0 = "OpenSSL 0." ascii  // Very old!
    condition:
        any of them
}

rule Detect_RSA_DER_Sequence {
    meta:
        description = "Detects RSA DER-encoded key material (ASN.1 SEQUENCE)"
        severity     = "CRITICAL"
    strings:
        // RSA public key DER magic: SEQUENCE + INTEGER markers
        $der_rsa = { 30 82 ?? ?? 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 }
    condition:
        $der_rsa
}
```

**`yara_rules/tls_strings.yar`**
```yara
rule Detect_TLS10_11_Config {
    meta:
        description = "Detects TLS 1.0 / 1.1 protocol string in config or binary"
        severity     = "CRITICAL"
        quantum      = "BROKEN_BY_SHORS"
    strings:
        $tls10a = "TLSv1.0" nocase
        $tls10b = "TLSv1" nocase fullword
        $tls11  = "TLSv1.1" nocase
        $ssl3   = "SSLv3" nocase
        $ssl2   = "SSLv2" nocase
    condition:
        any of them
}

rule Detect_DES_String {
    meta:
        description = "Detects DES cipher string references"
        severity     = "CRITICAL"
    strings:
        $des_cbc   = "DES-CBC" ascii
        $des3_cbc  = "DES-EDE3-CBC" ascii
        $des_java  = "DESede" ascii
    condition:
        any of them
}
```

#### 4.4.2 Binary Scanner C++ Class

```cpp
// core/include/BinaryScanner.h
#pragma once
#include "IScanner.h"
#include <yara.h>        // libyara C API
#include <capstone/capstone.h>

namespace ecdat {

class BinaryScanner : public IScanner {
public:
    BinaryScanner();
    ~BinaryScanner() override;

    FindingList scanFile(const std::filesystem::path& path) override;
    std::string name() const override { return "BinaryScanner"; }

private:
    YR_COMPILER* m_yaraCompiler{nullptr};
    YR_RULES*    m_yaraRules{nullptr};
    csh          m_csHandle{0};          // Capstone handle

    void initYara();
    void initCapstone();
    void cleanup();

    FindingList runYara(const std::filesystem::path& path);
    FindingList runCapstone(const std::filesystem::path& path);

    // Helpers
    bool isBinaryFile(const std::filesystem::path& path) const;
    static void yaraCallback(YR_SCAN_CONTEXT* ctx, int message,
                             void* messageData, void* userData);
};

} // namespace ecdat
```

```cpp
// core/src/BinaryScanner.cpp (key sections)

BinaryScanner::BinaryScanner() {
    initYara();
    initCapstone();
}

void BinaryScanner::initYara() {
    yr_initialize();
    yr_compiler_create(&m_yaraCompiler);

    // Load all .yar rule files from yara_rules/ directory
    std::filesystem::path rulesDir = "yara_rules";
    for (auto& entry : std::filesystem::directory_iterator(rulesDir)) {
        if (entry.path().extension() == ".yar") {
            FILE* f = fopen(entry.path().c_str(), "r");
            yr_compiler_add_file(m_yaraCompiler, f, nullptr,
                                 entry.path().filename().c_str());
            fclose(f);
        }
    }
    yr_compiler_get_rules(m_yaraCompiler, &m_yaraRules);
}

void BinaryScanner::initCapstone() {
    // Initialize for x86-64; can be extended to ARM
    cs_open(CS_ARCH_X86, CS_MODE_64, &m_csHandle);
    cs_option(m_csHandle, CS_OPT_DETAIL, CS_OPT_ON);
}

// YARA callback collects matches into FindingList
struct YaraCallbackData {
    FindingList* findings;
    std::string  filePath;
};

void BinaryScanner::yaraCallback(YR_SCAN_CONTEXT* ctx, int message,
                                  void* messageData, void* userData) {
    if (message != CALLBACK_MSG_RULE_MATCHING) return;

    auto* data = static_cast<YaraCallbackData*>(userData);
    YR_RULE* rule = static_cast<YR_RULE*>(messageData);

    CryptoFinding f;
    f.id            = "yara-" + std::string(rule->identifier);
    f.type          = FindingType::BINARY_SIGNATURE;
    f.filePath      = data->filePath;
    f.algorithmName = rule->identifier;
    f.scannerSource = "BinaryScanner/YARA";

    // Read severity from rule meta
    YR_META* meta;
    yr_rule_metas_foreach(rule, meta) {
        if (std::string(meta->identifier) == "severity") {
            std::string sev = meta->string;
            if (sev == "CRITICAL")  f.riskLevel = RiskLevel::CRITICAL;
            else if (sev == "MODERATE") f.riskLevel = RiskLevel::MODERATE;
            else f.riskLevel = RiskLevel::SAFE;
        }
        if (std::string(meta->identifier) == "pqc_action") {
            f.pqcReplacement = meta->string;
        }
    }

    // Collect byte offsets of matched strings
    YR_STRING* yaraStr;
    yr_rule_strings_foreach(rule, yaraStr) {
        YR_MATCH* match;
        yr_string_matches_foreach(ctx, yaraStr, match) {
            f.offset = static_cast<uint64_t>(match->offset);
            data->findings->push_back(f);
        }
    }
}
```

---

### 4.5 Config & Certificate Scanner

```cpp
// core/src/ConfigScanner.cpp

class ConfigScanner : public IScanner {
public:
    FindingList scanFile(const std::filesystem::path& path) override;
    std::string name() const override { return "ConfigScanner"; }

private:
    FindingList scanDockerfile(const std::string& content,
                               const std::filesystem::path& path);
    FindingList scanNginxConf(const std::string& content,
                               const std::filesystem::path& path);
    FindingList scanPemCertificate(const std::filesystem::path& path);
    FindingList scanDependencyFile(const std::string& content,
                                    const std::filesystem::path& path);
};

FindingList ConfigScanner::scanPemCertificate(const std::filesystem::path& path) {
    // Use OpenSSL C API to parse X.509
    FindingList findings;
    FILE* f = fopen(path.c_str(), "r");
    if (!f) return {};

    X509* cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    if (!cert) return {};

    // --- Check public key algorithm ---
    EVP_PKEY* pkey = X509_get_pubkey(cert);
    int keyType = EVP_PKEY_base_id(pkey);
    int keyBits = EVP_PKEY_bits(pkey);

    CryptoFinding f2;
    f2.id         = generateId();
    f2.type       = FindingType::KEY_MATERIAL;
    f2.filePath   = path.string();
    f2.keyLength  = keyBits;
    f2.scannerSource = "ConfigScanner/X509";

    if (keyType == EVP_PKEY_RSA) {
        f2.algorithmName = "RSA-" + std::to_string(keyBits);
        f2.algorithmFamily = "Asymmetric";
        f2.riskLevel = (keyBits < 2048) ? RiskLevel::CRITICAL : RiskLevel::CRITICAL;
        f2.quantumThreat = QuantumThreat::BROKEN_BY_SHORS;
        f2.pqcReplacement = "Replace TLS cert with ML-KEM hybrid cert";
        f2.cweId = "CWE-327";
    } else if (keyType == EVP_PKEY_EC) {
        f2.algorithmName = "ECDSA-" + std::to_string(keyBits);
        f2.algorithmFamily = "Asymmetric-ECC";
        f2.riskLevel = RiskLevel::CRITICAL;
        f2.quantumThreat = QuantumThreat::BROKEN_BY_SHORS;
        f2.pqcReplacement = "Replace with ML-DSA-65 (Dilithium) certificate";
        f2.cweId = "CWE-327";
    }

    // --- Check certificate validity and expiry ---
    ASN1_TIME* notAfter = X509_get_notAfter(cert);
    // Convert and add expiry as matchedSnippet
    char buf[128];
    ASN1_TIME_print_ex(nullptr, notAfter, 0); // simplified

    findings.push_back(std::move(f2));

    // Check signature algorithm
    int sigAlg = X509_get_signature_nid(cert);
    if (sigAlg == NID_md5WithRSAEncryption || sigAlg == NID_sha1WithRSAEncryption) {
        CryptoFinding sigFinding;
        sigFinding.id = generateId();
        sigFinding.algorithmName = OBJ_nid2sn(sigAlg);
        sigFinding.riskLevel = RiskLevel::CRITICAL;
        sigFinding.quantumThreat = QuantumThreat::WEAKENED_BY_GROVERS;
        sigFinding.cweId = "CWE-328";
        sigFinding.pqcReplacement = "Re-sign with SHA-256 or SHA-3";
        sigFinding.filePath = path.string();
        sigFinding.scannerSource = "ConfigScanner/X509";
        findings.push_back(std::move(sigFinding));
    }

    X509_free(cert);
    EVP_PKEY_free(pkey);
    return findings;
}
```

---

## 5. Engine 2 — CBOM & Mosca Risk Calculator

### 5.1 CycloneDX CBOM Builder

The output must be valid **CycloneDX v1.5 JSON**. Below is the complete generator.

```cpp
// core/include/CbomBuilder.h
#pragma once
#include "CryptoFinding.h"
#include <nlohmann/json.hpp>
#include <string>

namespace ecdat {

class CbomBuilder {
public:
    // Build a complete CycloneDX CBOM JSON from findings list
    nlohmann::json build(const FindingList& findings,
                         const std::string& projectName,
                         const std::string& projectVersion);

    // Serialize to formatted JSON string
    std::string toJsonString(const FindingList& findings,
                             const std::string& projectName,
                             const std::string& projectVersion);

private:
    nlohmann::json buildComponent(const CryptoFinding& f) const;
    nlohmann::json buildMetadata(const std::string& projectName,
                                 const std::string& projectVersion) const;
    std::string riskLevelToString(RiskLevel r) const;
    std::string quantumThreatToString(QuantumThreat q) const;
    std::string getCurrentTimestamp() const;
};

} // namespace ecdat
```

```cpp
// core/src/CbomBuilder.cpp

nlohmann::json CbomBuilder::build(const FindingList& findings,
                                   const std::string& projectName,
                                   const std::string& projectVersion) {
    using json = nlohmann::json;

    json cbom;

    // ── Top-level CycloneDX structure ──────────────────────────
    cbom["bomFormat"]   = "CycloneDX";
    cbom["specVersion"] = "1.5";
    cbom["serialNumber"] = "urn:uuid:" + generateUUID();
    cbom["version"]     = 1;

    // ── Metadata ───────────────────────────────────────────────
    cbom["metadata"] = {
        {"timestamp", getCurrentTimestamp()},
        {"tools", json::array({
            {
                {"vendor", "ECDAT Project"},
                {"name", "Enterprise Cryptographic Discovery & Analysis Tool"},
                {"version", "1.0.0"}
            }
        })},
        {"component", {
            {"type", "application"},
            {"name", projectName},
            {"version", projectVersion},
            {"bom-ref", "project-root"}
        }}
    };

    // ── Components — one per finding ──────────────────────────
    json components = json::array();
    for (const auto& finding : findings) {
        components.push_back(buildComponent(finding));
    }
    cbom["components"] = components;

    // ── Dependencies ──────────────────────────────────────────
    cbom["dependencies"] = json::array({
        {{"ref", "project-root"}, {"dependsOn", json::array()}}
    });

    // ── Vulnerabilities (quantum risk as advisory) ────────────
    json vulnerabilities = json::array();
    for (const auto& f : findings) {
        if (f.riskLevel == RiskLevel::CRITICAL) {
            vulnerabilities.push_back({
                {"bom-ref", f.id},
                {"id", "QUANTUM-" + f.algorithmName},
                {"source", {{"name", "NIST PQC Migration Guide"}}},
                {"ratings", json::array({
                    {
                        {"source", {{"name", "ECDAT Mosca Engine"}}},
                        {"severity", "critical"},
                        {"method", "other"}
                    }
                })},
                {"description", "Algorithm vulnerable to Shor's algorithm on CRQC"},
                {"recommendation", f.pqcReplacement}
            });
        }
    }
    cbom["vulnerabilities"] = vulnerabilities;

    return cbom;
}

nlohmann::json CbomBuilder::buildComponent(const CryptoFinding& f) const {
    using json = nlohmann::json;

    json comp;
    comp["bom-ref"] = f.id;
    comp["type"]    = "cryptographic-asset";  // CycloneDX CBOM extension

    comp["name"]    = f.algorithmName;
    comp["version"] = "N/A";

    // CycloneDX cryptoProperties extension
    json cryptoProps;
    cryptoProps["assetType"]       = f.algorithmFamily;
    cryptoProps["algorithmProperties"] = {
        {"primitive",     f.algorithmFamily},
        {"keyLength",     f.keyLength},
        {"executionEnvironment", "unknown"},
        {"implementationPlatform", f.provider.empty() ? "unspecified" : f.provider},
        {"certificationLevel", json::array()},
        {"mode",          f.mode.empty() ? "unknown" : f.mode},
        {"padding",       "unknown"},
        {"cryptoFunctions", json::array({"encrypt"})}
    };
    comp["cryptoProperties"] = cryptoProps;

    // ECDAT extensions for quantum risk
    comp["properties"] = json::array({
        {{"name", "ecdat:riskLevel"},      {"value", riskLevelToString(f.riskLevel)}},
        {{"name", "ecdat:quantumThreat"},  {"value", quantumThreatToString(f.quantumThreat)}},
        {{"name", "ecdat:filePath"},        {"value", f.filePath}},
        {{"name", "ecdat:lineNumber"},      {"value", std::to_string(f.lineNumber)}},
        {{"name", "ecdat:pqcReplacement"}, {"value", f.pqcReplacement}},
        {{"name", "ecdat:cweId"},          {"value", f.cweId}},
        {{"name", "ecdat:scannerSource"},  {"value", f.scannerSource}},
        {{"name", "ecdat:matchedSnippet"}, {"value", f.matchedSnippet}}
    });

    // External references
    if (!f.cweId.empty()) {
        comp["externalReferences"] = json::array({
            {
                {"type", "advisories"},
                {"url",  "https://cwe.mitre.org/data/definitions/" +
                         f.cweId.substr(4) + ".html"},
                {"comment", "CWE reference for " + f.algorithmName}
            }
        });
    }

    return comp;
}
```

---

### 5.2 Mosca's Theorem Engine

```cpp
// core/include/MoscaEngine.h
#pragma once
#include "CryptoFinding.h"
#include <string>
#include <vector>

namespace ecdat {

struct MoscaInput {
    double dataSecrecyLifetime;  // X — years data must stay secret
    double migrationTime;        // Y — years to complete PQC migration
    double quantumArrivalTime;   // Z — years until CRQC (default: 10)
};

enum class MoscaStatus {
    RED_ALERT,       // X + Y > Z — already vulnerable TODAY
    AMBER_WARNING,   // X + Y within 20% of Z — act soon
    GREEN_SAFE       // Adequate time margin
};

struct MoscaResult {
    MoscaStatus status;
    double      riskScore;      // (X + Y) / Z — > 1.0 = RED
    std::string statusMessage;
    std::string actionRequired;
    double      daysToDeadline; // negative means already past
    std::string recommendation;
};

struct SystemMoscaReport {
    MoscaInput  input;
    MoscaResult overall;
    // Per-algorithm results
    struct AlgoRisk {
        std::string algorithmName;
        MoscaResult result;
        int         instanceCount;
    };
    std::vector<AlgoRisk> perAlgorithm;
};

class MoscaEngine {
public:
    // Core theorem calculation
    MoscaResult calculate(const MoscaInput& input) const;

    // Full report for a set of findings
    SystemMoscaReport generateReport(const FindingList& findings,
                                     const MoscaInput& input) const;

    // Quick check: is this specific algorithm at risk?
    bool isAtRisk(const std::string& algorithm, const MoscaInput& input) const;
};

} // namespace ecdat
```

```cpp
// core/src/MoscaEngine.cpp

MoscaResult MoscaEngine::calculate(const MoscaInput& input) const {
    MoscaResult result;

    double total = input.dataSecrecyLifetime + input.migrationTime;
    result.riskScore = total / input.quantumArrivalTime;

    if (total > input.quantumArrivalTime) {
        // ── RED ALERT ─────────────────────────────────────────
        result.status = MoscaStatus::RED_ALERT;
        result.statusMessage =
            "CRITICAL: X + Y (" + std::to_string(total) + " years) exceeds Z ("
            + std::to_string(input.quantumArrivalTime) + " years). "
            "Harvest-Now-Decrypt-Later attacks make this data ALREADY AT RISK.";
        result.actionRequired = "Initiate emergency PQC hybrid migration immediately.";
        result.recommendation =
            "1. Deploy ML-KEM-768 (Kyber) for all key encapsulation.\n"
            "2. Deploy ML-DSA-65 (Dilithium) for all digital signatures.\n"
            "3. Enable hybrid mode: TLS with X25519+Kyber key exchange.\n"
            "4. Re-encrypt all archived sensitive data with AES-256-GCM.\n"
            "5. Replace all X.509 certificates with PQC-hybrid certificates.";
    } else if (result.riskScore > 0.80) {
        // ── AMBER WARNING ─────────────────────────────────────
        result.status = MoscaStatus::AMBER_WARNING;
        result.statusMessage =
            "WARNING: Only " + std::to_string(input.quantumArrivalTime - total)
            + " years margin. Migration must begin within 6 months.";
        result.actionRequired =
            "Begin PQC migration planning. Prioritize CRITICAL-risk assets.";
        result.recommendation =
            "1. Audit and prioritize all CRITICAL-level crypto assets.\n"
            "2. Begin phased ML-KEM / ML-DSA deployment.\n"
            "3. Plan certificate lifecycle updates.";
    } else {
        // ── GREEN SAFE ────────────────────────────────────────
        result.status = MoscaStatus::GREEN_SAFE;
        result.statusMessage =
            "SAFE: " + std::to_string(input.quantumArrivalTime - total)
            + " years margin available for migration.";
        result.actionRequired =
            "Monitor NIST PQC standards. Begin awareness and planning.";
        result.recommendation =
            "1. Track NIST PQC standardization updates.\n"
            "2. Evaluate PQC library readiness (liboqs, BoringSSL PQC).\n"
            "3. Crypto-agility: design systems to swap algorithms easily.";
    }

    result.daysToDeadline = (input.quantumArrivalTime - total) * 365.25;
    return result;
}

SystemMoscaReport MoscaEngine::generateReport(const FindingList& findings,
                                               const MoscaInput& input) const {
    SystemMoscaReport report;
    report.input   = input;
    report.overall = calculate(input);

    // Group by algorithm
    std::unordered_map<std::string, int> algoCounts;
    for (const auto& f : findings) {
        if (f.quantumThreat == QuantumThreat::BROKEN_BY_SHORS) {
            algoCounts[f.algorithmName]++;
        }
    }

    for (const auto& [algo, count] : algoCounts) {
        SystemMoscaReport::AlgoRisk ar;
        ar.algorithmName = algo;
        ar.instanceCount = count;
        // RSA/ECC are immediately at risk — use full X for those
        ar.result = calculate(input);
        report.perAlgorithm.push_back(ar);
    }

    return report;
}
```

---

## 6. Engine 3 — PQC Recommendation Engine

```cpp
// core/include/PqcRecommendationEngine.h
#pragma once
#include "CryptoFinding.h"
#include <string>
#include <unordered_map>
#include <vector>

namespace ecdat {

struct PqcRecommendation {
    std::string legacyAlgorithm;
    std::string nistStandard;       // "FIPS 203 (ML-KEM)"
    std::string algorithmName;      // "ML-KEM-768 (Kyber)"
    std::string securityLevel;      // "NIST Security Level 3"
    std::string useCase;            // "Key Encapsulation"
    std::string hybridMode;         // "X25519 + ML-KEM-768"
    std::string implementationLib;  // "liboqs, BoringSSL, OpenSSL 3.x"
    std::string migrationSteps;     // Step-by-step migration guide
    std::string rationale;
};

class PqcRecommendationEngine {
public:
    PqcRecommendationEngine();

    // Get recommendation for a specific algorithm
    PqcRecommendation getRecommendation(const std::string& algorithmName) const;

    // Annotate a full FindingList with PQC recommendations
    void annotate(FindingList& findings) const;

    // Generate a migration roadmap document
    std::string generateRoadmap(const FindingList& findings) const;

private:
    std::unordered_map<std::string, PqcRecommendation> m_db;
    void loadDatabase();
};

} // namespace ecdat
```

```cpp
// core/src/PqcRecommendationEngine.cpp

void PqcRecommendationEngine::loadDatabase() {

    // ── RSA (all variants) ──────────────────────────────────────────────
    m_db["RSA"] = {
        "RSA",
        "FIPS 203 / FIPS 204",
        "ML-KEM-768 (Kyber768) + ML-DSA-65 (Dilithium3)",
        "NIST Security Level 3 (128-bit post-quantum)",
        "Key Encapsulation (ML-KEM) + Digital Signature (ML-DSA)",
        "RSA-2048 + ML-KEM-768 (hybrid transition)",
        "liboqs 0.10+, BoringSSL PQC branch, OpenSSL 3.x + oqs-provider",
        "STEP 1: Add liboqs as dependency.\n"
        "STEP 2: Replace RSA key generation with OQS_KEM_keypair(OQS_KEM_alg_kyber_768).\n"
        "STEP 3: Enable hybrid mode: use RSA for backward compat + Kyber for new sessions.\n"
        "STEP 4: Update TLS configuration to add X25519Kyber768Draft00 group.\n"
        "STEP 5: Phase out RSA after full migration verified.\n"
        "STEP 6: Rotate all RSA private keys and re-issue certificates.",
        "Shor's algorithm breaks RSA in polynomial time on a CRQC. "
        "ML-KEM is NIST FIPS 203 (2024), the only standardized PQC KEM."
    };

    // ── ECDSA / ECDH ───────────────────────────────────────────────────
    m_db["ECDSA"] = {
        "ECDSA",
        "FIPS 204",
        "ML-DSA-65 (Dilithium3)",
        "NIST Security Level 3",
        "Digital Signature",
        "ECDSA-P256 + ML-DSA-65 (hybrid)",
        "liboqs, BouncyCastle PQC, OpenSSL + oqs-provider",
        "STEP 1: Import OQS_SIG_keypair(OQS_SIG_alg_dilithium_3).\n"
        "STEP 2: Sign data with both ECDSA (legacy) and ML-DSA (new).\n"
        "STEP 3: Verify clients can validate ML-DSA signatures.\n"
        "STEP 4: Remove ECDSA after cutover date.",
        "Shor's algorithm breaks ECC. ML-DSA provides 3.3KB signatures vs 64B ECDSA — plan for larger TLS handshakes."
    };

    m_db["ECDH"]  = m_db["ECDSA"]; // Similar threat model
    m_db["ECDH"].algorithmName  = "ML-KEM-768 (Kyber768)";
    m_db["ECDH"].useCase        = "Key Encapsulation";
    m_db["ECDH"].nistStandard   = "FIPS 203";

    // ── DH ────────────────────────────────────────────────────────────
    m_db["DH"] = {
        "Diffie-Hellman",
        "FIPS 203",
        "ML-KEM-768 (Kyber768)",
        "NIST Security Level 3",
        "Key Exchange",
        "DHE-2048 + ML-KEM-768",
        "liboqs, OpenSSL 3.x + oqs-provider",
        "Replace DH in TLS with X25519+Kyber hybrid key exchange groups.",
        "Shor's algorithm solves the discrete logarithm problem underlying DH."
    };

    // ── DES / 3DES ────────────────────────────────────────────────────
    m_db["DES"] = {
        "DES",
        "N/A (Deprecated by NIST)",
        "AES-256-GCM",
        "NIST Security Level 5 (classical)",
        "Symmetric Encryption",
        "N/A",
        "OpenSSL EVP, libsodium, NaCl",
        "STEP 1: Replace EVP_des_*() calls with EVP_aes_256_gcm().\n"
        "STEP 2: Generate 256-bit keys using RAND_bytes(key, 32).\n"
        "STEP 3: Use GCM mode for authenticated encryption.\n"
        "STEP 4: Never reuse IVs — generate fresh 12-byte IV per message.",
        "DES (56-bit) is trivially broken classically. Even 3DES is deprecated by NIST (2024)."
    };
    m_db["3DES"] = m_db["DES"];
    m_db["DES/3DES"] = m_db["DES"];

    // ── AES-128 ──────────────────────────────────────────────────────
    m_db["AES-128"] = {
        "AES-128",
        "N/A (Upgrade key size)",
        "AES-256-GCM",
        "NIST Security Level 5",
        "Symmetric Encryption (Authenticated)",
        "N/A",
        "OpenSSL EVP_aes_256_gcm(), libsodium crypto_aead_aes256gcm",
        "STEP 1: Change key generation from 16-byte to 32-byte.\n"
        "STEP 2: Replace EVP_aes_128_cbc() with EVP_aes_256_gcm().\n"
        "STEP 3: Add authentication tag verification.",
        "Grover's algorithm reduces AES-128 to ~64-bit effective security on CRQC. AES-256 reduces to ~128-bit — still safe."
    };

    // ── MD5 ───────────────────────────────────────────────────────────
    m_db["MD5"] = {
        "MD5",
        "N/A (Deprecated)",
        "SHA-3-256 (FIPS 202) or BLAKE3",
        "NIST Security Level 2",
        "Cryptographic Hash",
        "N/A",
        "OpenSSL EVP_sha3_256(), BLAKE3 C library",
        "STEP 1: Replace MD5() calls with EVP_Digest(data, len, hash, &hlen, EVP_sha3_256(), NULL).\n"
        "STEP 2: If MD5 used for checksums only (non-security), SHA-256 is acceptable.\n"
        "STEP 3: Update any stored MD5 hashes in databases.",
        "MD5 is classically broken (collision attacks). Grover's halves pre-image resistance on CRQC."
    };

    // ── SHA-1 ─────────────────────────────────────────────────────────
    m_db["SHA-1"] = {
        "SHA-1",
        "N/A (Deprecated by NIST 2030)",
        "SHA-256 or SHA-3-256",
        "NIST Security Level 3",
        "Cryptographic Hash",
        "N/A",
        "OpenSSL EVP_sha256() or EVP_sha3_256()",
        "STEP 1: Replace SHA1() with SHA256() or EVP_sha3_256().\n"
        "STEP 2: Update TLS certificate signature algorithms to SHA-256.\n"
        "STEP 3: Re-sign all code signing certificates.",
        "SHA-1 broken by SHAttered attack (2017). NIST deprecating by 2030."
    };

    // ── RC4 ───────────────────────────────────────────────────────────
    m_db["RC4"] = {
        "RC4",
        "N/A (Prohibited)",
        "ChaCha20-Poly1305",
        "NIST Security Level 3",
        "Stream Cipher",
        "N/A",
        "OpenSSL EVP_chacha20_poly1305(), libsodium",
        "STEP 1: Remove all RC4 cipher suites from TLS configuration.\n"
        "STEP 2: Replace with TLS_CHACHA20_POLY1305_SHA256 cipher suite.\n"
        "STEP 3: Use ChaCha20-Poly1305 for application-layer encryption.",
        "RC4 has multiple fatal biases. Prohibited by RFC 7465."
    };

    // ── TLS 1.0/1.1 ──────────────────────────────────────────────────
    m_db["TLS 1.0"] = {
        "TLS 1.0 / TLS 1.1",
        "N/A (Deprecated by RFC 8996)",
        "TLS 1.3 with PQC hybrid groups",
        "N/A",
        "Transport Security Protocol",
        "TLS 1.3 + X25519+Kyber768 hybrid key exchange",
        "OpenSSL 3.x with oqs-provider, wolfSSL PQC edition",
        "STEP 1: Set minimum TLS version to TLS 1.3 in server config.\n"
        "STEP 2: Disable TLS_RSA_* cipher suites entirely.\n"
        "STEP 3: Enable groups: X25519MLKEM768 in TLS extensions.\n"
        "STEP 4: Test with clients supporting PQC hybrid TLS.",
        "TLS 1.0/1.1 have known protocol vulnerabilities (BEAST, POODLE) AND use quantum-vulnerable cipher suites."
    };
}
```

---

## 7. Qt Desktop UI — Complete Design

### 7.1 Main Window Layout

```
┌──────────────────────────────────────────────────────────────────────────┐
│  🔐 ECDAT — Enterprise Cryptographic Discovery & Analysis Tool     [─][□][×]│
├──────────────────────────────────────────────────────────────────────────┤
│  [File] [Scan] [Reports] [Settings] [Help]                               │
├──────────────────────────────────────────────────────────────────────────┤
│ ┌─────────────────────┐ ┌────────────────────────────────────────────┐  │
│ │  SCAN CONFIGURATION  │ │              RISK DASHBOARD                │  │
│ │                     │ │                                            │  │
│ │ Target:             │ │  ┌──────────┐ ┌──────────┐ ┌──────────┐   │  │
│ │ [Browse Folder...]  │ │  │ CRITICAL │ │ MODERATE │ │   SAFE   │   │  │
│ │                     │ │  │    12    │ │    8     │ │    5     │   │  │
│ │ Scan Types:         │ │  └──────────┘ └──────────┘ └──────────┘   │  │
│ │ ☑ Source Code       │ │                                            │  │
│ │ ☑ Binaries          │ │         [MOSCA GAUGE WIDGET]               │  │
│ │ ☑ Certificates      │ │                                            │  │
│ │ ☑ Config Files      │ │  X: [15] years   Y: [3] years  Z: [10]    │  │
│ │                     │ │                                            │  │
│ │ Mosca Parameters:   │ │  Risk Score: 1.8 ████████████▒▒ CRITICAL  │  │
│ │ Data Lifetime X:    │ │                                            │  │
│ │ [══════════] 15 yr  │ └────────────────────────────────────────────┘  │
│ │ Migration Time Y:   │                                                  │
│ │ [══════════]  3 yr  │ ┌────────────────────────────────────────────┐  │
│ │ CRQC Arrival Z:     │ │         CBOM FINDINGS TABLE                 │  │
│ │ [══════════] 10 yr  │ │ ┌──────┬──────────┬────────┬──────────────┐ │  │
│ │                     │ │ │Risk  │Algorithm │File    │Replacement   │ │  │
│ │ [  START SCAN  ]    │ │ ├──────┼──────────┼────────┼──────────────┤ │  │
│ │ [  STOP        ]    │ │ │🔴 CR.│RSA-2048  │auth.cpp│ML-KEM-768    │ │  │
│ │                     │ │ │🟡 MO.│AES-128   │enc.py  │AES-256-GCM   │ │  │
│ │ Project Name:       │ │ │🔴 CR.│ECDSA     │tls.go  │ML-DSA-65     │ │  │
│ │ [              ]    │ │ │🟢 SA.│AES-256   │data.cpp│Safe          │ │  │
│ │                     │ │ └──────┴──────────┴────────┴──────────────┘ │  │
│ └─────────────────────┘ └────────────────────────────────────────────┘  │
├──────────────────────────────────────────────────────────────────────────┤
│ LIVE SCAN LOG                                           [Export CBOM JSON]│
│ [14:32:01] Scanning: /src/auth/rsa_handler.cpp          [Generate PDF]   │
│ [14:32:01] ⚠ CRITICAL: RSA-2048 usage at line 47                        │
│ [14:32:02] Scanning: /src/crypto/aes_wrapper.cpp                         │
│ [14:32:02] ⚠ MODERATE: AES-128-CBC at line 12                            │
│ [████████████████████░░░░] 78% — 234/300 files                           │
└──────────────────────────────────────────────────────────────────────────┘
```

### 7.2 MainWindow Class

```cpp
// ui/include/MainWindow.h
#pragma once
#include <QMainWindow>
#include <QSplitter>
#include <QProgressBar>
#include <QTableView>
#include <QTextEdit>
#include <QSlider>
#include <QLabel>
#include <QPushButton>
#include <QLineEdit>
#include <QCheckBox>
#include <QGroupBox>
#include <QTabWidget>
#include "ScanWorker.h"
#include "CbomTableModel.h"
#include "RiskGaugeWidget.h"
#include "HeatmapWidget.h"

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

private slots:
    void onBrowseFolder();
    void onStartScan();
    void onStopScan();
    void onScanProgress(int current, int total, const QString& message);
    void onScanFindingDiscovered(const ecdat::CryptoFinding& finding);
    void onScanCompleted(const ecdat::FindingList& allFindings);
    void onExportCbomJson();
    void onGeneratePdf();
    void onMoscaParameterChanged();
    void onTableRowSelected(const QModelIndex& index);
    void onFilterChanged(const QString& filter);

private:
    void setupUi();
    void setupMenuBar();
    void setupScanConfigPanel();
    void setupDashboardPanel();
    void setupFindingsTable();
    void setupLogPanel();
    void setupStatusBar();
    void applyDarkTheme();
    void updateMoscaDashboard();

    // ── UI Elements ───────────────────────────────────────────
    // Left panel — config
    QGroupBox*    m_configGroup;
    QLineEdit*    m_targetPathEdit;
    QPushButton*  m_browseBtn;
    QCheckBox*    m_scanSourceCb;
    QCheckBox*    m_scanBinaryCb;
    QCheckBox*    m_scanCertCb;
    QCheckBox*    m_scanConfigCb;
    QSlider*      m_sliderX;  // Data lifetime
    QSlider*      m_sliderY;  // Migration time
    QSlider*      m_sliderZ;  // Quantum arrival
    QLabel*       m_labelX, *m_labelY, *m_labelZ;
    QLineEdit*    m_projectNameEdit;
    QPushButton*  m_startBtn;
    QPushButton*  m_stopBtn;

    // Right top panel — dashboard
    QLabel*       m_criticalCountLabel;
    QLabel*       m_moderateCountLabel;
    QLabel*       m_safeCountLabel;
    RiskGaugeWidget* m_gaugeWidget;
    QLabel*       m_moscaStatusLabel;
    QLabel*       m_moscaMessageLabel;

    // Right middle — table
    QTableView*     m_findingsTable;
    CbomTableModel* m_tableModel;
    QLineEdit*      m_filterEdit;

    // Bottom — log
    QTextEdit*    m_logEdit;
    QProgressBar* m_progressBar;
    QPushButton*  m_exportJsonBtn;
    QPushButton*  m_exportPdfBtn;

    // ── Backend ────────────────────────────────────────────────
    ScanWorker*     m_scanWorker{nullptr};
    ecdat::FindingList m_allFindings;
};
```

### 7.3 Risk Gauge Widget (Custom QPainter)

```cpp
// ui/src/RiskGaugeWidget.cpp

void RiskGaugeWidget::paintEvent(QPaintEvent*) {
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);

    QRectF rect = this->rect().adjusted(20, 20, -20, -20);
    QPointF center = rect.center();
    double  radius = std::min(rect.width(), rect.height()) / 2.0;

    // ── Background arc ─────────────────────────────────────────
    // Draw three colored segments: green (0-60°), yellow (60-120°), red (120-180°)
    auto drawArc = [&](double startAngle, double spanAngle, QColor color) {
        QPainterPath path;
        path.arcTo(QRectF(center.x() - radius, center.y() - radius,
                          radius * 2, radius * 2),
                   startAngle, spanAngle);
        QPen pen(color, 18, Qt::SolidLine, Qt::RoundCap);
        painter.strokePath(path, pen);
    };

    drawArc(180, -60, QColor("#27AE60")); // Green: Safe
    drawArc(120, -60, QColor("#F39C12")); // Yellow: Moderate
    drawArc(60,  -60, QColor("#E74C3C")); // Red: Critical

    // ── Needle ─────────────────────────────────────────────────
    // riskScore: 0.0 = safe (180°), 2.0 = critical (0°)
    double clampedScore = std::clamp(m_riskScore, 0.0, 2.0);
    double needleAngleDeg = 180.0 - (clampedScore / 2.0) * 180.0;
    double needleAngleRad = qDegreesToRadians(needleAngleDeg);

    QPointF needleTip(
        center.x() + (radius - 25) * std::cos(needleAngleRad),
        center.y() - (radius - 25) * std::sin(needleAngleRad)
    );

    painter.setPen(QPen(Qt::white, 3));
    painter.drawLine(center, needleTip);

    // ── Center circle ──────────────────────────────────────────
    painter.setBrush(QBrush(QColor("#2C3E50")));
    painter.drawEllipse(center, 8.0, 8.0);

    // ── Score text ─────────────────────────────────────────────
    painter.setPen(Qt::white);
    painter.setFont(QFont("Segoe UI", 14, QFont::Bold));
    painter.drawText(rect, Qt::AlignHCenter | Qt::AlignBottom,
                     QString("Risk Score: %1").arg(m_riskScore, 0, 'f', 2));
}
```

### 7.4 CBOM Table Model

```cpp
// ui/include/CbomTableModel.h
#pragma once
#include <QAbstractTableModel>
#include "CryptoFinding.h"

class CbomTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    explicit CbomTableModel(QObject* parent = nullptr);

    void setFindings(const ecdat::FindingList& findings);
    void addFinding(const ecdat::CryptoFinding& finding);
    void setFilter(const QString& text);
    const ecdat::CryptoFinding& findingAt(int row) const;

    int rowCount(const QModelIndex&) const override;
    int columnCount(const QModelIndex&) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation, int role) const override;

    // Column indices
    enum Column {
        COL_RISK = 0,
        COL_ALGORITHM,
        COL_FAMILY,
        COL_KEY_BITS,
        COL_FILE,
        COL_LINE,
        COL_CWE,
        COL_QUANTUM_THREAT,
        COL_PQC_REPLACEMENT,
        COL_SCANNER,
        COL_COUNT
    };

private:
    ecdat::FindingList m_allFindings;
    ecdat::FindingList m_filteredFindings;
    QString            m_filter;

    QVariant riskLevelIcon(ecdat::RiskLevel r) const;
    QVariant riskLevelColor(ecdat::RiskLevel r) const;
};
```

### 7.5 Dark Theme Stylesheet

```css
/* ui/resources/styles/ecdat_dark.qss */

QMainWindow {
    background-color: #1A1D2E;
    color: #ECF0F1;
}

QWidget {
    background-color: #1A1D2E;
    color: #ECF0F1;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}

QGroupBox {
    background-color: #242738;
    border: 1px solid #3D405B;
    border-radius: 8px;
    margin-top: 12px;
    padding: 12px;
    font-weight: bold;
    color: #00D4FF;
}

QPushButton#startBtn {
    background-color: #27AE60;
    color: white;
    border: none;
    border-radius: 6px;
    padding: 10px 20px;
    font-weight: bold;
    font-size: 14px;
}

QPushButton#startBtn:hover    { background-color: #2ECC71; }
QPushButton#startBtn:pressed  { background-color: #1E8449; }

QPushButton#stopBtn {
    background-color: #E74C3C;
    color: white;
    border: none;
    border-radius: 6px;
    padding: 10px 20px;
    font-weight: bold;
}

QPushButton#exportBtn {
    background-color: #2980B9;
    color: white;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
}

QTableView {
    background-color: #1E2132;
    alternate-background-color: #242738;
    gridline-color: #3D405B;
    border: 1px solid #3D405B;
    border-radius: 4px;
    selection-background-color: #3498DB;
}

QHeaderView::section {
    background-color: #2C3E50;
    color: #00D4FF;
    padding: 6px;
    border: 1px solid #3D405B;
    font-weight: bold;
}

QProgressBar {
    background-color: #2C3E50;
    border: 1px solid #3D405B;
    border-radius: 4px;
    text-align: center;
    color: white;
    height: 22px;
}

QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                stop:0 #1ABC9C, stop:1 #3498DB);
    border-radius: 4px;
}

QTextEdit#logPanel {
    background-color: #0D1117;
    color: #58D68D;
    border: 1px solid #3D405B;
    font-family: "Consolas", "Courier New", monospace;
    font-size: 12px;
}

QSlider::groove:horizontal {
    height: 6px;
    background: #3D405B;
    border-radius: 3px;
}

QSlider::handle:horizontal {
    background: #3498DB;
    width: 16px;
    height: 16px;
    border-radius: 8px;
    margin: -5px 0;
}

QSlider::sub-page:horizontal { background: #3498DB; border-radius: 3px; }

QLabel#criticalBadge {
    background-color: #E74C3C;
    color: white;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 20px;
    font-weight: bold;
}

QLabel#moderateBadge {
    background-color: #F39C12;
    color: white;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 20px;
    font-weight: bold;
}

QLabel#safeBadge {
    background-color: #27AE60;
    color: white;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 20px;
    font-weight: bold;
}
```

### 7.6 ScanWorker (QThread Bridge)

```cpp
// ui/include/ScanWorker.h
#pragma once
#include <QThread>
#include "CryptoFinding.h"
#include "ScanOrchestrator.h"

class ScanWorker : public QThread {
    Q_OBJECT
public:
    explicit ScanWorker(QObject* parent = nullptr);
    void configure(const QString& targetPath,
                   bool scanSource, bool scanBinary,
                   bool scanCert,   bool scanConfig,
                   const QString& projectName);
    void stop() { m_stopRequested = true; }

protected:
    void run() override;

signals:
    void progressUpdate(int current, int total, const QString& message);
    void findingDiscovered(const ecdat::CryptoFinding& finding);
    void scanCompleted(const ecdat::FindingList& allFindings);
    void errorOccurred(const QString& error);

private:
    QString m_targetPath;
    bool    m_scanSource{true};
    bool    m_scanBinary{true};
    bool    m_scanCert{true};
    bool    m_scanConfig{true};
    QString m_projectName;
    bool    m_stopRequested{false};
};
```

```cpp
// ui/src/ScanWorker.cpp
void ScanWorker::run() {
    try {
        ecdat::ScanOrchestrator orchestrator;

        // Register scanners based on user selection
        if (m_scanSource) orchestrator.addScanner(
            std::make_unique<ecdat::SourceCodeScanner>());
        if (m_scanBinary) orchestrator.addScanner(
            std::make_unique<ecdat::BinaryScanner>());
        if (m_scanCert || m_scanConfig) orchestrator.addScanner(
            std::make_unique<ecdat::ConfigScanner>());

        // Progress callback bridges to Qt signals
        auto progressCb = [this](int cur, int total, const std::string& msg) {
            if (m_stopRequested) return;
            emit progressUpdate(cur, total, QString::fromStdString(msg));
        };

        // Finding callback emits each finding as discovered
        auto findingCb = [this](const ecdat::CryptoFinding& f) {
            emit findingDiscovered(f);
        };

        ecdat::FindingList findings =
            orchestrator.scanPath(m_targetPath.toStdString(),
                                  progressCb, findingCb,
                                  [this]{ return m_stopRequested; });

        emit scanCompleted(findings);

    } catch (const std::exception& ex) {
        emit errorOccurred(QString::fromStdString(ex.what()));
    }
}
```

### 7.7 PDF Report Exporter

```cpp
// ui/src/ReportExporter.cpp
#include <QPrinter>
#include <QPainter>
#include <QTextDocument>
#include <QDateTime>

void ReportExporter::exportPdf(const ecdat::FindingList& findings,
                                const ecdat::MoscaResult& mosca,
                                const QString& outputPath) {
    QPrinter printer(QPrinter::HighResolution);
    printer.setOutputFormat(QPrinter::PdfFormat);
    printer.setOutputFileName(outputPath);
    printer.setPageSize(QPageSize::A4);

    // Build HTML content for the PDF
    QString html = R"(
    <html><head>
    <style>
        body { font-family: Arial, sans-serif; margin: 30px; color: #2C3E50; }
        h1   { color: #2980B9; border-bottom: 2px solid #2980B9; }
        h2   { color: #E74C3C; }
        .critical { color: #E74C3C; font-weight: bold; }
        .moderate { color: #F39C12; font-weight: bold; }
        .safe     { color: #27AE60; font-weight: bold; }
        table { width: 100%; border-collapse: collapse; margin: 15px 0; }
        th    { background: #2C3E50; color: white; padding: 8px; }
        td    { border: 1px solid #BDC3C7; padding: 6px; }
        tr:nth-child(even) { background: #ECF0F1; }
        .mosca-red    { background: #FADBD8; border-left: 5px solid #E74C3C; padding: 15px; }
        .mosca-green  { background: #D5F5E3; border-left: 5px solid #27AE60; padding: 15px; }
    </style></head><body>
    )";

    // Header
    html += QString("<h1>🔐 ECDAT — Cryptographic Risk Assessment Report</h1>");
    html += QString("<p><b>Generated:</b> %1 | <b>Tool:</b> ECDAT v1.0 | "
                    "<b>Organisation:</b> NTRO</p>")
            .arg(QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss"));

    // Mosca section
    QString moscaClass = (mosca.status == ecdat::MoscaStatus::RED_ALERT)
                         ? "mosca-red" : "mosca-green";
    html += QString("<div class='%1'><h2>Mosca's Theorem Result</h2>"
                    "<p><b>Status:</b> %2</p>"
                    "<p><b>Risk Score:</b> %3</p>"
                    "<p><b>Message:</b> %4</p>"
                    "<p><b>Required Action:</b> %5</p></div>")
            .arg(moscaClass)
            .arg(QString::fromStdString(mosca.statusMessage))
            .arg(mosca.riskScore, 0, 'f', 2)
            .arg(QString::fromStdString(mosca.statusMessage))
            .arg(QString::fromStdString(mosca.actionRequired));

    // Findings table
    html += "<h2>Cryptographic Findings (CBOM Inventory)</h2>"
            "<table><tr><th>Risk</th><th>Algorithm</th><th>Key Bits</th>"
            "<th>File</th><th>Line</th><th>PQC Replacement</th></tr>";

    for (const auto& f : findings) {
        QString riskStr, riskClass;
        switch (f.riskLevel) {
            case ecdat::RiskLevel::CRITICAL:
                riskStr = "🔴 CRITICAL"; riskClass = "critical"; break;
            case ecdat::RiskLevel::MODERATE:
                riskStr = "🟡 MODERATE"; riskClass = "moderate"; break;
            default:
                riskStr = "🟢 SAFE";     riskClass = "safe";     break;
        }
        html += QString("<tr><td class='%1'>%2</td><td>%3</td><td>%4</td>"
                        "<td>%5</td><td>%6</td><td>%7</td></tr>")
                .arg(riskClass, riskStr,
                     QString::fromStdString(f.algorithmName),
                     QString::number(f.keyLength),
                     QString::fromStdString(
                         std::filesystem::path(f.filePath).filename().string()),
                     QString::number(f.lineNumber),
                     QString::fromStdString(f.pqcReplacement));
    }
    html += "</table></body></html>";

    QTextDocument doc;
    doc.setHtml(html);
    doc.print(&printer);
}
```

---

## 8. CMake Build System

```cmake
# CMakeLists.txt (top-level)
cmake_minimum_required(VERSION 3.25)
project(ECDAT VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

# ── Find Packages ──────────────────────────────────────────────────────
find_package(Qt6 REQUIRED COMPONENTS
    Core Widgets PrintSupport Svg Charts Concurrent)

find_package(nlohmann_json REQUIRED)   # via vcpkg
find_package(OpenSSL REQUIRED)
find_package(YARA QUIET)               # may need manual hints
find_package(Capstone QUIET)

# ── Core Library (no Qt) ───────────────────────────────────────────────
file(GLOB_RECURSE CORE_SOURCES "core/src/*.cpp")
file(GLOB_RECURSE CORE_HEADERS "core/include/*.h")

add_library(ecdat_core STATIC ${CORE_SOURCES} ${CORE_HEADERS})
target_include_directories(ecdat_core PUBLIC core/include)
target_link_libraries(ecdat_core PUBLIC
    nlohmann_json::nlohmann_json
    OpenSSL::SSL
    OpenSSL::Crypto
)

# Link YARA if found, otherwise provide stub
if(YARA_FOUND)
    target_link_libraries(ecdat_core PUBLIC ${YARA_LIBRARIES})
    target_include_directories(ecdat_core PUBLIC ${YARA_INCLUDE_DIRS})
else()
    message(WARNING "YARA not found — binary scanner will use regex fallback")
    target_compile_definitions(ecdat_core PUBLIC ECDAT_NO_YARA)
endif()

# Link Capstone if found
if(Capstone_FOUND)
    target_link_libraries(ecdat_core PUBLIC Capstone::Capstone)
else()
    message(WARNING "Capstone not found — disassembly disabled")
    target_compile_definitions(ecdat_core PUBLIC ECDAT_NO_CAPSTONE)
endif()

# ── Qt UI Application ─────────────────────────────────────────────────
file(GLOB_RECURSE UI_SOURCES "ui/src/*.cpp")
file(GLOB_RECURSE UI_HEADERS "ui/include/*.h")

qt6_add_resources(UI_RESOURCES ui/resources/app.qrc)

add_executable(ecdat_app WIN32
    ${UI_SOURCES}
    ${UI_HEADERS}
    ${UI_RESOURCES}
)

target_include_directories(ecdat_app PRIVATE ui/include core/include)
target_link_libraries(ecdat_app PRIVATE
    ecdat_core
    Qt6::Core
    Qt6::Widgets
    Qt6::PrintSupport
    Qt6::Svg
    Qt6::Charts
    Qt6::Concurrent
)

# ── Tests ─────────────────────────────────────────────────────────────
find_package(Catch2 3 REQUIRED)
file(GLOB_RECURSE TEST_SOURCES "tests/*.cpp")
add_executable(ecdat_tests ${TEST_SOURCES})
target_link_libraries(ecdat_tests PRIVATE
    ecdat_core
    Catch2::Catch2WithMain
)

include(CTest)
include(Catch)
catch_discover_tests(ecdat_tests)
```

---

## 9. 36-Hour Hackathon Execution Plan

### Phase 1: Core Scanning Engine (Hours 0–12)

| Hour | Task | Owner | Verification |
|---|---|---|---|
| 0–1 | Clone repo, run CMake, confirm Qt6 links | All | `cmake --build` succeeds |
| 1–2 | Implement `CryptoFinding.h` + `IScanner.h` | Dev A | Compiles cleanly |
| 2–5 | `SourceCodeScanner.cpp` — implement all 25+ patterns | Dev A | `test_source_scanner` passes |
| 5–7 | Load YARA rules, test `BinaryScanner` on sample ELF | Dev B | YARA matches AES S-box in test binary |
| 7–9 | `ConfigScanner` — X.509 cert parsing via OpenSSL | Dev B | Parses RSA-2048 cert correctly |
| 9–11 | `ScanOrchestrator` — thread pool + aggregation | Dev A | Directory scan completes |
| 11–12 | Unit tests passing for all three scanners | All | `ctest` green |

### Phase 2: CBOM & Risk Calculation (Hours 12–24)

| Hour | Task | Owner | Verification |
|---|---|---|---|
| 12–14 | `CbomBuilder.cpp` — CycloneDX JSON output | Dev A | Valid against CycloneDX JSON schema |
| 14–16 | `MoscaEngine.cpp` — all three status levels | Dev B | `test_mosca_engine` passes all edge cases |
| 16–18 | `PqcRecommendationEngine.cpp` — full database | Dev A | All algorithms have recommendations |
| 18–20 | Qt `MainWindow` skeleton — layout, dark theme | Dev C | App launches, no crashes |
| 20–22 | `ScanWorker` — QThread bridge, signals working | Dev B | Live log output appears in UI |
| 22–24 | `CbomTableModel` — table populates during scan | Dev C | Table shows findings with color coding |

### Phase 3: Dashboard & Presentation (Hours 24–36)

| Hour | Task | Owner | Verification |
|---|---|---|---|
| 24–26 | `RiskGaugeWidget` — QPainter gauge renders | Dev C | Needle moves with Mosca score |
| 26–28 | Mosca parameter sliders — real-time recalculation | Dev B | Changing X/Y/Z updates gauge & status |
| 28–30 | CBOM JSON export button | Dev A | Valid JSON file written to disk |
| 30–32 | PDF report generation — QPrinter + HTML | Dev C | PDF opens, shows all findings |
| 32–34 | Test on synthetic vulnerable repos (all 3 languages) | All | Demo finds 20+ intentional vulnerabilities |
| 34–35 | UI polish — icons, QSS tweaks, error handling | Dev C | No crashes on edge cases |
| 35–36 | Demo rehearsal + presentation slides | All | 10-min demo ready |

---

## 10. Test Repository — Synthetic Vulnerable Codebase

### `test_targets/vulnerable_cpp/main.cpp`
```cpp
// ⚠️ INTENTIONALLY VULNERABLE — Demo target only
#include <openssl/rsa.h>
#include <openssl/md5.h>
#include <openssl/des.h>
#include <openssl/ec.h>
#include <string>

// CWE-321: Hardcoded cryptographic key
const unsigned char HARDCODED_KEY[] =
    "0123456789ABCDEF0123456789ABCDEF"; // 32-byte key exposed in source

void weakHashing(const std::string& data) {
    unsigned char hash[MD5_DIGEST_LENGTH];
    MD5((unsigned char*)data.c_str(), data.size(), hash); // CWE-328
}

RSA* generateWeakRSA() {
    // RSA-1024 — critically weak
    return RSA_generate_key(1024, RSA_F4, nullptr, nullptr); // CWE-327
}

void useDES() {
    DES_cblock key;
    DES_key_schedule ks;
    DES_set_key_unchecked(&key, &ks); // Quantum-broken
}
```

### `test_targets/vulnerable_python/crypto_ops.py`
```python
# ⚠️ INTENTIONALLY VULNERABLE — Demo target only
import hashlib
from Crypto.Cipher import DES, AES, ARC4
from Crypto.PublicKey import RSA
import ssl

# CWE-328: MD5 for password hashing
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

# CWE-327: RSA-1024
def generate_key():
    key = RSA.generate(1024)  # Quantum-vulnerable
    return key

# CWE-327: RC4 stream cipher
def rc4_encrypt(data: bytes, key: bytes) -> bytes:
    cipher = ARC4.new(key)
    return cipher.encrypt(data)

# CWE-326: Old TLS
context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # TLS 1.0!
```

### `test_targets/vulnerable_java/CryptoUtil.java`
```java
// ⚠️ INTENTIONALLY VULNERABLE — Demo target only
import javax.crypto.Cipher;
import java.security.*;

public class CryptoUtil {
    // CWE-327: RSA with PKCS1 padding
    public byte[] encryptRSA(byte[] data, PublicKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    // CWE-328: MD5 hash
    public byte[] hashData(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }

    // CWE-327: DES cipher
    public byte[] encryptDES(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, /* key */ null);
        return cipher.doFinal(data);
    }
}
```

---

## 11. Verification & Demo Checklist

### Pre-Demo Verification
- [ ] `cmake --build` succeeds with zero warnings on `-Wall -Wextra`
- [ ] `ctest` passes: all Mosca engine + CBOM builder + source scanner tests
- [ ] App launches and applies dark theme correctly
- [ ] Scanning `test_targets/vulnerable_cpp/` finds ≥ 5 CRITICAL findings
- [ ] Scanning `test_targets/vulnerable_python/` finds MD5, DES, ARC4, TLS1.0
- [ ] CBOM JSON export is valid against CycloneDX v1.5 schema
- [ ] PDF report opens correctly in PDF viewer
- [ ] Mosca sliders update gauge in real-time
- [ ] Setting X=15, Y=3, Z=10 → RED ALERT status
- [ ] Setting X=3,  Y=1, Z=10 → GREEN SAFE status

### NTRO Judge Demo Script
1. **Open ECDAT** → show dark professional UI
2. **Browse** to `test_targets/vulnerable_cpp/` → start scan
3. **Watch live log** as findings populate in real-time
4. **Table** shows CRITICAL RSA-1024, CRITICAL MD5, CRITICAL DES
5. **Set Mosca parameters** X=15, Y=3, Z=10 → gauge goes RED
6. **Click on RSA finding** → right panel shows ML-KEM-768 recommendation
7. **Export CBOM JSON** → show valid CycloneDX structure
8. **Generate PDF** → professional executive report
9. **Explain threat** — "Harvest Now, Decrypt Later" scenario

---

> [!TIP]
> **For maximum SIH impact**: During the demo, pre-load a realistic codebase (any public C++ or Python crypto library on GitHub) and show ECDAT discover real hidden vulnerabilities — this is far more convincing than a purely synthetic test.

> [!NOTE]
> **Quantum Arrival Time (Z)**: NIST, NSA, and CISA currently estimate 10–15 years for a Cryptographically Relevant Quantum Computer. Use Z=10 for conservative (worst-case) risk assessment in the demo.

---

*Document Version: 1.0 | Created: 2026-08-24 | SIH26164 | ECDAT Team*

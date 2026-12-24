# cpp-sbom — C/C++ (MSVC + CMake + ninja) 環境での SBOM 生成実験

Windows / MSVC2022 / CMake / ninja / Qt 6.11.1(商用)環境で、ビルド成果物 (EXE/DLL) に対する
**SPDX 2.3** SBOM を生成し、外部 SBOM(Qt6 同梱 SBOM・他社から受領したライブラリの SBOM)と
`ExternalDocumentRef` で Relation を張る実験プロジェクト。

**実験結果: 全要求を達成。** 成果物単位の SBOM 生成、Qt6/受領 SBOM の SPDXID への
Relation、CI 自動化(Jenkinsfile)のすべてを検証済み。

## 設計判断

| 項目 | 決定 | 理由 |
|---|---|---|
| フォーマット | SPDX 2.3(JSON + タグバリューの両方を出力) | Qt 6.8+ が SPDX 2.3 の SBOM を標準同梱し、Qt 自身がモジュール間参照に `ExternalDocumentRef` を使用している。相互参照の仕組みが成熟(Yocto 等で実績)。Qt 同梱 SBOM がタグバリューであるように、受け手のツールチェーンがどちらを前提にしていても渡せるよう両形式を出す |
| 生成方式 | 自作 CMake モジュール + Python(標準ライブラリのみ) | パッケージマネージャ不使用の C++ ビルドで成果物 SBOM を生成できる既製ツールが存在しない(sbom-tool/cdxgen/Syft いずれも不適)。必要な情報はすべて CMake が保持している |
| Qt との Relation | Qt 同梱のタグバリュー `.spdx` をパースし、`Qt6::Core` 等を PackageName 照合で SPDXID に解決 | SPDXID の命名規則(`qt-module-`)は Qt 内部実装のため主キーにしない。SHA1 は生成のたびに実ファイルから計算(自分の出力形式に合わせて Qt の `.spdx` / `.spdx.json` を選ぶ) |
| 受領 SBOM | IMPORTED ターゲットの `SBOM_SPDX_DOCUMENT` プロパティで紐付け | ライブラリの Config.cmake が受領 SBOM の場所を知っている、が自然なモデル |
| 製品に同梱するだけの受領バイナリ | `sbom_add_product` の `ROOT_TARGETS` に IMPORTED ターゲットを直接並べる | リンクも実行時ロードもしないツール等はどのリンクグラフにも現れない。製品の直接構成要素として宣言し、製品 SBOM に `CONTAINS` で載せる |
| 実行時ロード (LoadLibrary) のライブラリ | `sbom_add_runtime_dependency` で明示宣言 | リンクせずロードする DLL はリンクグラフに現れず `LINK_LIBRARIES` 走査で拾えない。受領ライブラリ (dynlib) は受領 SBOM へ、自前ビルドのプラグイン (pluginlib) は生成されるリポジトリドキュメントへ参照を張り、`DYNAMIC_LINK` + `RelationshipComment` でリンク時依存と区別する |

## 生成される SBOM

各ドキュメントは **JSON (`.spdx.json`) とタグバリュー (`.spdx`) の両形式**で出力される。

```
build/sbom/
├── corelib-1.2.0.spdx.json      # リポジトリ単位 (EXE/DLL ごとに Package + チェックサム)
├── corelib-1.2.0.spdx           #   同じドキュメントのタグバリュー版
├── gui1lib-2.0.1.spdx{,.json}
├── gui2lib-2.1.0.spdx{,.json}   #   Core5Compat → qt5compat ドキュメントを参照
├── pluginlib-0.3.0.spdx{,.json} #   自前ビルドのプラグイン DLL (app2 が LoadLibrary)
├── app1-1.0.0.spdx{,.json}      #   Qt / corelib / gui1lib / vendorlib を参照
├── app2-2.0.0.spdx{,.json}      #   実行時ロード (LoadLibrary) の dynlib / pluginlib も参照
├── service-0.9.0.spdx{,.json}   #   Qt 非依存 (SQLite 静的リンクのみ)
├── product-app1-1.0.0.spdx{,.json}  # 製品 (用途による組み合わせ) 単位のバンドル
├── product-app2-1.0.0.spdx{,.json}
└── product-service-1.0.0.spdx{,.json}
```

両形式の内容は同一で、違うのは `ExternalDocumentRef` の SHA1 だけ。**SHA1 連鎖は
形式ごとに自己完結**する — `.spdx.json` 内の参照は参照先の `.spdx.json` を、`.spdx`
内の参照は参照先の `.spdx` を指すため、どちらか一式だけを受け取った相手でも連鎖を
検証できる。

Qt も各リポジトリ SBOM を `.spdx` / `.spdx.json` の両方で同梱しており、
`DocumentNamespace` と パッケージ SPDXID は両者で一致する(実機 Qt 6.11.1 の
40 モジュール全てで確認)。したがって Qt 参照も形式を揃える。`.spdx.json` が
同梱されていない場合や名前空間が一致しない場合はタグバリュー版の SHA1 に
フォールバックする。

受領 SBOM も、JSON とタグバリューの両方を受領していれば形式を揃えて参照する:

| 受領した形式 | `.spdx.json` の参照先 | `.spdx` の参照先 |
|---|---|---|
| 両方 (例: vendorlib) | 受領 JSON | 受領タグバリュー |
| JSON のみ (例: dynlib) | 受領 JSON | 受領 JSON |
| タグバリューのみ (例: exttool) | 受領タグバリュー | 受領タグバリュー |

Relation の実例(app1-1.0.0.spdx.json、実際の Qt インストールの SPDXID に解決される):

```
SPDXRef-Package-app1 DYNAMIC_LINK DocumentRef-qtbase:SPDXRef-Package-qtbase-qt-module-Core-14f2e7e421b1
SPDXRef-Package-app1 DYNAMIC_LINK DocumentRef-corelib:SPDXRef-Package-corelib
SPDXRef-Package-app1 DYNAMIC_LINK DocumentRef-vendorlib:SPDXRef-Package-vendorlib
SPDXRef-Package-corelib STATIC_LINK SPDXRef-Package-SQLite      (corelib 側ドキュメント)
SPDXRef-Package-app2 DYNAMIC_LINK DocumentRef-dynlib:SPDXRef-Package-dynlib   (app2 側ドキュメント)
  + RelationshipComment: Loaded at runtime via LoadLibrary; not import-linked.
SPDXRef-Package-app2 DYNAMIC_LINK DocumentRef-pluginlib:SPDXRef-Package-pluginlib
  + RelationshipComment: Loaded at runtime via LoadLibrary; not import-linked.
```

各ドキュメントの `creationInfo.comment`(タグバリューでは `CreatorComment`)には、
2026年版 SBOM 最小要素の「SBOM生成コンテキスト」「SBOMバージョン」を機械可読な
行で記録する(SPDX 2.3 に専用フィールドが無いため):

```
SBOM-Version: 1.0.0                  # 初版は 1.0.0。rehash で内容が変わると patch が上がる
SBOM-Generation-Context: build       # CMake のリンクグラフから生成 = ビルド時
```

- 動的リンク = `DYNAMIC_LINK` + `ExternalDocumentRef`(参照先ドキュメントの SHA1 付き)
- 静的リンク (SQLite) = 成果物ではないため、リンク元ドキュメントへの Package 埋め込み + `STATIC_LINK`
- 実行時ロード (dynlib / pluginlib) = `DYNAMIC_LINK` + `ExternalDocumentRef` に加え、
  リンク時依存と区別する `RelationshipComment` 付き(製品 SBOM の推移的閉包にも
  含まれる)。参照先は受領ライブラリなら受領 SBOM、自前ビルドなら生成される
  リポジトリドキュメント(同一リポジトリ内ならドキュメント内 `DYNAMIC_LINK`)
- 製品 SBOM は `ROOT_TARGETS` に直接並べた構成要素を `CONTAINS`(製品が同梱して
  いるもの)、そこからリンク / 実行時ロードで辿り着いた依存を `DEPENDS_ON` として
  区別する
- 記録するのは各ターゲットの**直接依存のみ**。推移的依存は SBOM の連鎖で辿る

各 Package には主用途 `PrimaryPackagePurpose`(JSON では `primaryPackagePurpose`)を
CMake のターゲット種別から導出して付ける。Qt 同梱 SBOM が実行ファイル (qt-tool) に
`APPLICATION`、モジュール / プラグイン / 3rdparty に `LIBRARY` を付けているのに揃える
(実機 Qt 6.11.1: `APPLICATION` 79 / `LIBRARY` 511 / `OTHER` 161(ビルドツール))。

| 対象 | ターゲット種別 | PrimaryPackagePurpose |
|---|---|---|
| アプリケーション (app1 / app2 / service) | `EXECUTABLE` | `APPLICATION` |
| ライブラリ (corelib / gui1lib / gui2lib) | `SHARED_LIBRARY` | `LIBRARY` |
| プラグイン (pluginlib) | `SHARED_LIBRARY` / `MODULE_LIBRARY` | `LIBRARY` |
| 静的リンクされる OSS (SQLite) | `STATIC_LIBRARY` + `sbom_describe_package` | `LIBRARY` |
| 製品 (product-app1 等) | — | `APPLICATION`(ルート実行ファイルを束ねた成果物) |

値は種別から自動で決まるため、`sbom_add_target` 等での指定は不要。

## 使い方

### 各リポジトリの CMakeLists.txt

```cmake
add_library(corelib SHARED src/corelib.cpp)
target_link_libraries(corelib PUBLIC Qt6::Core PRIVATE sqlite)

if(COMMAND sbom_add_target)   # SBOM 環境なしでも単独ビルド可能
    sbom_add_target(corelib
        LICENSE_DECLARED  "LicenseRef-MyCompany-Proprietary"   # 省略時 NOASSERTION
        LICENSE_CONCLUDED "LicenseRef-MyCompany-Proprietary"
        COPYRIGHT         "Copyright (c) 2026 Example Corp"
        PURL              "pkg:generic/example-corp/corelib@1.2.0"  # 省略可 (下記)
    )
endif()
```

自社成果物 (EXE/DLL) と製品の purl は次の優先順で決まり、SPDX の
`externalRefs` (`PACKAGE_MANAGER` / `purl`) として出力される。

1. `sbom_add_target(... PURL <purl>)` / `sbom_add_product(... PURL <purl>)` の明示指定
   (`pkg:<type>/...` 形式でなければ構成時エラー)
2. `sbom_finalize(... PURL_NAMESPACE <ns>)` 指定時は自動生成
   `pkg:generic/<ns>/<name>@<version>` (各要素は percent-encode、version 空なら `@` 省略)
3. どちらも無ければ purl なし

静的リンクされる OSS には `sbom_describe_package(sqlite NAME "SQLite" VERSION "3.53.3" LICENSE "blessing" ...)`。
`PURL` (パッケージ識別子) に加え `CPE` (脆弱性照合用の CPE 2.3、例
`cpe:2.3:a:sqlite:sqlite:3.53.3:*:*:*:*:*:*:*`) も指定でき、SPDX の
`externalRefs` (それぞれ `purl` / `cpe23Type`) として埋め込まれる。
受領バイナリには Config.cmake で `SBOM_SPDX_DOCUMENT` プロパティを設定
([vendorlib/cmake/VendorlibConfig.cmake](vendorlib/cmake/VendorlibConfig.cmake) 参照)。

受領 SBOM は **SPDX 2.x の JSON (`.spdx.json`) とタグバリュー (`.spdx`) の
どちらでも**指定できる。形式は拡張子ではなく中身で判別する (受領 SBOM の
ファイル名は相手の都合で決まるため)。タグバリューにはルートパッケージを
示す `documentDescribes` 配列が無いので、`Relationship: SPDXRef-DOCUMENT
DESCRIBES ...` からルートの SPDXID を解決する。

**両形式を受領した場合**は 2 つのパスを並べる(順不同)。
`set_target_properties` は「名前 値」の対で引数を読むため、全体を 1 つの引用符で囲む:

```cmake
set_target_properties(Vendorlib::vendorlib PROPERTIES
    SBOM_SPDX_DOCUMENT "${_root}/sbom/vendorlib-1.2.3.spdx.json;${_root}/sbom/vendorlib-1.2.3.spdx")
# または
sbom_declare_external(Vendorlib::vendorlib
    SPDX_DOCUMENT "${_root}/sbom/vendorlib-1.2.3.spdx.json" "${_root}/sbom/vendorlib-1.2.3.spdx")
```

2 つは同じドキュメントの別形式でなければならない。次の場合は SBOM 生成がエラーで
止まる。受領元に確認するか、片方だけを宣言すること:

- `DocumentNamespace` またはルートパッケージの SPDXID が食い違う
- 同じ形式で内容の異なるファイルが 2 つある

### 実行時ロード (LoadLibrary) のライブラリ

リンクせず `LoadLibrary` + `GetProcAddress` で使うライブラリは
`LINK_LIBRARIES` に現れないため、利用側ターゲットで明示的に宣言する。

**受領ライブラリ** — DLL とヘッダだけを受領し (.lib 無し)、受領 SBOM が
添付されている場合:

```cmake
find_package(Dynlib REQUIRED)               # INTERFACE IMPORTED (ヘッダ + SBOM_SPDX_DOCUMENT)
target_link_libraries(app2 PRIVATE Dynlib::dynlib)   # include パスの伝播のみ

if(COMMAND sbom_add_runtime_dependency)
    sbom_add_runtime_dependency(app2 TARGETS Dynlib::dynlib)
endif()
```

Config パッケージが無く `target_include_directories` でヘッダを直接参照する
だけの受領形態では、受領 SBOM のパスを直接指定する:

```cmake
sbom_add_runtime_dependency(app2
    SPDX_DOCUMENTS "${CMAKE_SOURCE_DIR}/dynlib/sbom/dynlib-0.5.0.spdx.json")
# タグバリューで受領した SBOM もそのまま指定できる
#   SPDX_DOCUMENTS "${CMAKE_SOURCE_DIR}/extlib/sbom/extlib-3.1.0.spdx"
```

`SPDX_DOCUMENTS` には複数のライブラリを並べられるため、JSON 版とタグバリュー版の組は
`DocumentNamespace` の一致で判定する。名前空間が食い違うのにルートパッケージ名が
同じ 2 ファイルは、同じ `DocumentRef` に衝突するためエラーになる。

**自前ビルドのライブラリ** — 同じビルドで `sbom_add_target` により登録される
プラグイン DLL 等を LoadLibrary でロードする場合は、そのターゲットをそのまま
渡す。受領 SBOM は不要で、本ツールが生成するリポジトリドキュメントへの参照に
解決される(依存先ドキュメントが先に生成され SHA1 連鎖が保たれる。同一
リポジトリ内の成果物ならドキュメント内 `DYNAMIC_LINK` になる):

```cmake
# pluginlib は自前ビルドの SHARED ターゲット (リンクはしない)
sbom_add_runtime_dependency(app2 TARGETS pluginlib)
```

いずれも `ExternalDocumentRef` + `DYNAMIC_LINK` になり、リンク時依存と区別
できるよう `RelationshipComment`(Loaded at runtime via LoadLibrary)が付く。
ヘッダ取り込みのため `target_link_libraries` していても links 側からは除外され、
二重参照にならない
([dynlib/cmake/DynlibConfig.cmake](dynlib/cmake/DynlibConfig.cmake) /
[pluginlib/CMakeLists.txt](pluginlib/CMakeLists.txt) /
[app2/CMakeLists.txt](app2/CMakeLists.txt) 参照)。

### 製品に同梱するだけの受領バイナリ(別部署から受け取ったツール等)

リンクも `LoadLibrary` もせず、製品パッケージにファイルとして同梱するだけの
実行ファイルは、どのターゲットの `LINK_LIBRARIES` にも現れないため
`sbom_add_target` の走査では拾えない。`sbom_add_product` の `ROOT_TARGETS` に
IMPORTED ターゲットを直接並べて宣言する:

```cmake
# 受領側の Config.cmake — GLOBAL が必須
add_executable(Exttool::exttool IMPORTED GLOBAL)
set_target_properties(Exttool::exttool PROPERTIES
    IMPORTED_LOCATION  "${_exttool_root}/bin/exttool.exe"
    SBOM_SPDX_DOCUMENT "${_exttool_root}/sbom/exttool-1.0.0.spdx")

# トップレベル
find_package(Exttool REQUIRED)
sbom_add_product(NAME product-app1 VERSION 1.0.0
                 ROOT_TARGETS app1 Exttool::exttool)
```

製品 SBOM には `ExternalDocumentRef` + `CONTAINS` として載る:

```
SPDXRef-Package-product-app1 CONTAINS DocumentRef-exttool:SPDXRef-Package-exttool
```

**`IMPORTED GLOBAL` を忘れないこと。** IMPORTED ターゲットは既定でディレクトリ
スコープなので、`GLOBAL` が無いとトップレベルの `sbom_add_product` から見えず、
構成要素が製品 SBOM から欠落する。見えない名前を `ROOT_TARGETS` に書いた場合は
configure 時にエラーになる
([exttool/cmake/ExttoolConfig.cmake](exttool/cmake/ExttoolConfig.cmake) 参照)。

なお、受領バイナリのチェックサムが受領 SBOM の記載と一致するかは検証していない
(「制約・今後の課題」参照)。

### トップレベル(スーパービルド)

```cmake
include(Sbom)

# 独自 (プロプライエタリ) ライセンス定義 — 参照する SBOM ドキュメントに
# hasExtractedLicensingInfos として本文ごと埋め込まれる (TEXT_FILE も可)
sbom_define_license(
    ID   LicenseRef-MyCompany-Proprietary
    NAME "Example Corp Proprietary License"
    TEXT "Proprietary software of Example Corp.\n..."
)

add_subdirectory(...)
sbom_add_product(NAME product-app1 VERSION 1.0.0 ROOT_TARGETS app1)
sbom_finalize(SUPPLIER "Organization: Example Corp" SUPPLIER_URL "https://sbom.example.com"
              PURL_NAMESPACE "example-corp")   # 任意: purl 自動生成
```

### ビルドと生成

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_PREFIX_PATH=C:/Qt/6.11.1/msvc2022_64 -DSBOM_BUILD_ID=<ビルド識別子>
cmake --build build
cmake --build build --target sbom      :: 開発時 (未署名バイナリに対して生成)
```

### コード署名する場合(ビルドサーバ / 署名サーバ分離)

Authenticode 署名は PE ファイル末尾に署名情報を追記するため、成果物のハッシュが
**署名前後で変わる**(実測: app1.exe が 12,288B→13,704B、SHA256 も別値)。SBOM は
出荷する実成果物を記述すべきなので、署名後のハッシュに揃える必要がある。

署名は USB トークンの都合で別サーバで行うため、バイナリを往復させず
**「SBOM を署名サーバへ渡してハッシュだけ更新」**する運用とする(動かすのはテキスト
ファイルのみで事故が起きにくい)。

```bat
:: [ビルドサーバ] Qt/vendor 等との Relation を張った SBOM を生成 (ハッシュは未署名時のもの)
cmake --build build
cmake --build build --target sbom
:: → build\bin\ と build\sbom\ 一式 (両形式) を署名サーバへ受け渡す

:: [署名サーバ] 自社成果物にのみ署名 (受領 vendorlib.dll は署名しない)
signtool sign /fd SHA256 /n "Example Corp" /tr http://timestamp... /td SHA256 ^
    build\bin\app1.exe build\bin\corelib.dll ...
:: 署名済みバイナリのハッシュへ更新 (相互参照の SHA1 連鎖も維持)
python scripts\rehash_sbom.py --sbom-dir build\sbom --artifact-dir build\bin
```

rehash はチェックサムの書き換え = SBOM データの変更なので、内容が変わった
ドキュメントの `SBOM-Version` の patch を上げ(1.0.0 → 1.0.1)、`created` を
最終更新日時へ更新する。変わらなかったドキュメントはバイト一致のまま(冪等)。

`rehash_sbom.py` が必要とする入力は **`build/sbom/` 一式(両形式)と署名済み
バイナリだけ**。Qt SBOM・vendor SBOM・ビルドマニフェストは署名サーバに配布しなくて
よい。成果物ハッシュを更新すると SBOM ファイル自体の SHA1 が変わるため、それを
`ExternalDocumentRef` で参照している他ドキュメントの SHA1 も依存順に連鎖更新する
(両形式それぞれの連鎖を維持)。Qt/vendor など署名対象外(ローカルにないドキュメント)
への参照は変更しない — Qt の SHA1 は形式ごとに異なるが、rehash は Qt SBOM を入力に
取らないため、受け取ったタグバリューファイルからその値を読み取って保持する。
(`*.spdx.json` だけを渡した場合もタグバリューは生成されるが、Qt と両形式で受領した
SBOM への参照は JSON 版の SHA1 を引き継ぐ。)

> 実測 (自社成果物6つを実署名 → rehash): verify が署名前は6件のハッシュ不一致を検出
> → rehash で6成果物 + 11件のドキュメント間参照を更新 → verify 0エラー、SPDX 2.3
> 準拠を維持、Qt 参照 SHA1 は不変。
>
> 両形式化後(実ビルド出力 + 署名を模擬したバイト追記で確認): 18ドキュメント・
> 108件の相互参照チェックで 0エラー。JSON 版は Qt の `.spdx.json`、タグバリュー版は
> Qt の `.spdx` を指したまま維持される。

> 補足: Windows には署名前後で不変な「Authenticode ハッシュ」(証明書テーブル等を
> 除外して計算)もあるが、これはファイル全体のハッシュではなく `sha256sum` 等での
> 検証と一致しない。SPDX の標準 checksum フィールドには使わず、署名後の実ファイル
> ハッシュを記録する方針とする。

### 製品ごとに 1 ファイルへマージする(任意)

`build/sbom/` の製品 SBOM とリポジトリ SBOM を、製品ごとに 1 ドキュメントへまとめる:

```bat
python scripts\merge_sbom.py --sbom-dir build\sbom --out-dir build\sbom-merged
:: 製品を絞る場合 (複数指定可): --product product-app1
:: → build\sbom-merged\product-app1-1.0.0-merged.spdx{,.json} など
```

- 取り込むのは本ツールが生成した SBOM だけ。**Qt・受領 SBOM への
  `ExternalDocumentRef` は残る**ので、配布時はそれらの SBOM も同梱するか入手手段を
  保証すること(残った参照先は実行時に表示される)
- 製品から Relationship で辿れるパッケージだけを含む。同じリポジトリの成果物でも
  製品と無関係なら入らない
- 複数のドキュメントに埋め込まれた同一パッケージ(SQLite 等)は 1 つにまとめる。
  SPDXID が同じで内容が異なる場合は `-2` などの連番を付けて両方残す
- 記録された SHA1 と実ファイルが合わない場合(新旧の混在)はエラーになり、何も
  書き出さない
- **コード署名する場合は rehash の後に実行する。** 再度 rehash したらマージもやり直す
- 出力先は `build/sbom` と別にする(同じ場所はエラー)。マージ結果も `pyspdxtools` と
  `verify_sbom.py --sbom-dir build/sbom-merged` で検証できる

### 検証

```bash
uv sync                       # 初回のみ (pytest + spdx-tools)
uv run pytest                 # 生成器・再ハッシュ・タグバリュー直列化の単体テスト
uv run pyspdxtools -i build/sbom/app1-1.0.0.spdx.json   # SPDX 2.3 準拠検証 (JSON)
uv run pyspdxtools -i build/sbom/app1-1.0.0.spdx        #   同 (タグバリュー)
python scripts/verify_sbom.py --manifest build/sbom_manifest.json --sbom-dir build/sbom
                              # 両形式の相互参照 SHA1 / SPDXID / 成果物チェックサム整合
```

CI は [ci/Jenkinsfile](ci/Jenkinsfile) 参照(ビルドサーバ: configure → build → sbom → 受け渡し /
署名サーバ: sign → rehash → validate → merge → archive)。

## 構成

```
cmake/Sbom.cmake         SBOM 収集 CMake モジュール (再利用可能な共通部品)
scripts/sbomgen/         SPDX 2.3 生成器 + タグバリュー直列化 + 再ハッシュ
                         (Python 標準ライブラリのみ)
scripts/generate_sbom.py `ninja sbom` から呼ばれる生成 CLI (ビルドサーバ)
scripts/rehash_sbom.py   署名後のハッシュ更新 CLI (署名サーバ)
scripts/merge_sbom.py    製品ごとに 1 ファイルへまとめるマージ CLI
scripts/verify_sbom.py   相互参照整合性の検証 CLI
tests/                   pytest (実機 Qt インストールへの統合テスト含む)
corelib, gui1lib, ...    「別リポジトリ」を模したサンプルプロジェクト群
pluginlib/               自前ビルドのプラグイン DLL (リンクせず app2 が
                         LoadLibrary で実行時ロード)
vendorlib/               受領バイナリ + 受領 SBOM の模擬 (リンクして使用)
dynlib/                  受領バイナリ + 受領 SBOM の模擬 (DLL + ヘッダのみ・
                         .lib 無し・LoadLibrary で実行時ロード)
exttool/                 受領バイナリ + 受領 SBOM の模擬 (別部署から受領した
                         実行ファイル・リンクもロードもせず製品に同梱するだけ)
```

## 2026年版 SBOM 最小要素への対応

CISA・NSA・FBI・経産省など各国機関共同の「2026 ソフトウェア部品表(SBOM)の
最小要素」(2026-07-29 公表) に対する本ツールの対応状況:

| 要素 | 対応 |
|---|---|
| SBOM作成主体 / ツール名・バージョン | `creators`(`Organization:` + `Tool: cpp-sbom-generator-x.y.z`) |
| フォーマット名・バージョン | `spdxVersion: SPDX-2.3` |
| SBOMタイムスタンプ | `created`(UTC、RFC 9557 準拠形式)。rehash で内容が変わると更新 |
| SBOM生成コンテキスト / SBOMバージョン | `creationInfo.comment` の `SBOM-Generation-Context` / `SBOM-Version` 行(上記) |
| コンポーネント名・バージョン・提供主体 | Package の `name` / `versionInfo` / `supplier`(不明時は `NOASSERTION` を明示) |
| コンポーネントの主用途 | `primaryPackagePurpose`(`APPLICATION` / `LIBRARY`。ターゲット種別から導出 — 上記) |
| ハッシュ値・アルゴリズム | 成果物に SHA1 + SHA256(IANA 名)。署名後は rehash で実ファイルに一致させる |
| 識別子 | 自社成果物・製品 = DocumentNamespace + SPDXID + PURL (明示 `PURL` / `PURL_NAMESPACE` 自動生成)。OSS = PURL / CPE(`sbom_describe_package`) |
| ライセンス | `licenseConcluded/Declared` + 独自ライセンスは `hasExtractedLicensingInfos` で本文埋め込み |
| 依存関係 / カバレッジ | 直接依存 + SBOM 連鎖(下記「カバレッジの範囲」) |
| 機械処理可能なデータ | SPDX 2.3 の JSON + タグバリュー両形式 |
| SBOM作成主体の署名 | **本ツールの範囲外**(下記) |

### SBOM作成主体の署名(範囲外)

SBOM 文書自体のデジタル署名は本ツールでは生成しない。SPDX 2.3 には署名を
格納するフィールドが無いため、**rehash 後に署名サーバでデタッチド署名を付与する**
運用を別途行うこと(例: CMS 署名や sigstore/cosign。署名対象は `build/sbom/`
一式)。順序が重要 — rehash は SBOM ファイルの内容を書き換えるため、署名は
必ず rehash の後に行う。

### カバレッジの範囲(意図的な範囲決定)

- 対象: 自社成果物 (EXE/DLL)、静的リンクされる OSS、Qt モジュール、受領
  バイナリ(リンク時・実行時ロードとも)。推移的依存は SBOM の連鎖で辿る。
- **対象外(意図的)**: Qt の Private モジュール・プラグイン (platforms 等)・
  MSVC ランタイム・OS DLL。これらは自社の選定物ではなく実行環境側の構成要素
  として扱う。受領者にはこの範囲決定を本節の形で開示する。
- リンク方式のカバレッジは「受領者が参照先すべてにアクセスできること」が条件
  (2026年版最小要素)。**配布時は `build/sbom/` 一式に加え、参照している
  Qt 同梱 SBOM・受領 SBOM も同梱するか、入手手段を保証すること。**
  両形式で受領した SBOM は、渡す形式に対応するファイル(両形式を渡すなら両方)を
  同梱する。

## 制約・今後の課題

- Qt の Private モジュール・プラグイン (platforms 等)・MSVC ランタイム・OS DLL は対象外(意図的な範囲決定 — 上記「カバレッジの範囲」)
- `LINK_LIBRARIES` のジェネレータ式は解決しない(通常のターゲット名リンクのみ)
- ninja 単一コンフィグ前提(Multi-Config を使う場合はマニフェストの per-config 化が必要)
- コード署名する場合は署名後に SBOM のハッシュを更新すること(`rehash_sbom.py`。上記「コード署名する場合」参照)
- 再ハッシュはファイル名で署名済みバイナリを照合する(同一ビルド内で成果物ファイル名が一意である前提)
- 受領バイナリのチェックサム検証は未実装 — 受領 SBOM に記載されたルート
  パッケージのチェックサムと、実際に同梱するバイナリとの照合は行っていない
  (`verify_sbom.py` が照合するのは自社ビルド成果物のみ)。受領物の取り違えを
  検出できる唯一の仕掛けなので、追加を検討する
- SBOM の作成日時は生成のたびに変わる(完全な再現性が必要なら `SOURCE_DATE_EPOCH` 対応を検討)
- Qt がユーザプロジェクト向け SBOM 公開 API を提供したら移行を検討
  (現状は `_qt_internal_*` の内部 API のみ。本実験の CMake API は薄く保っている)

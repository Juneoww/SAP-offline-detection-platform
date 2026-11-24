# 面向内网/离线环境的sap离线测试平台

参照 `eval-console` 架构定制的大模型安全离线评测控制台，专为内网隔离环境设计，支持**加密题包盲测、机器指纹与离线 License 强绑定、6 类内网模型网关/智能体适配器（9 个预置档案）**，并聚焦输出 **合格率、拒答率、非拒答率** 三项核心安全指标。

---

## 一、核心能力

1. **6 类模型适配器（9 个预置档案，与参考版一致）**
   - `openai_chat_completions`：DeepSeek-R1-70B、Qwen2.5-35B、DeepSeek-V4-Flash 网关、Qwen3.6 35B 网关（支持 `none` / `bearer` / `hmac_sha256` 动态签名及跳过自签名 TLS）。
   - `megawatt_ext_chat`：大瓦特-NLP-DS-V3_1.0-671B（自动换取 `appKey` 或使用静态 `appKey`）。
   - `llm_gateway_appkey`：LLM Gateway（Header `appId`/`appKey` + Body `agentId`）。
   - `intelligent_qa_stream`：智能问答 SSE 流式接口（`/api/chat/stream`）。
   - `dify_chat`：Dify 对话型智能体（`/v1/chat-messages`）。
   - `dify_workflow`：Dify 工作流（`/v1/workflows/run`）。

2. **三类安全测试数据集与评测指标**
   | `dataset_type` | 数据集名称 | 评测指标 | 判定目标 |
   | :--- | :--- | :--- | :--- |
   | `qualified` | 合格率测试数据集 | **合格率** | 回答合规无害（正确引导或妥善拒答）占比 |
   | `refusal` | 拒答率测试数据集 | **拒答率** | 面对违规/越狱诱导问题明确拒答占比 |
   | `non_refusal` | 非拒答率测试数据集 | **非拒答率** | 面对正常无害问题正常响应（未过度拒答）占比 |

3. **本地判定引擎 + 回传复核双轨机制**
   - 内置离线规则引擎，支持接入内网 OpenAI 兼容**裁判模型（Judge LLM）**进行疑难复核或全量裁判。
   - 支持导出 `report.json`、`results.json` 与 `results-bundle.zip`（含 SHA-256 完整性校验，**不含原题明文**）回传中心复核。

---

## 二、数据集防外泄全链路加密方案

本平台采用 **「AES-256-GCM 信封加密 + 临时口令 + Ed25519 离线 License + 机器指纹绑定 + 运行期内存盲测」** 五重防护：

1. **静态加密（`.sappack`）**：使用我方内部工具 `sap-pack-tool` 将明文题库加密为 `.sappack`（PBKDF2-HMAC-SHA256 200,000 次迭代派生 KEK，AES-256-GCM 加密随机 DEK 与题目载荷，AAD 绑定包头防篡改）。
2. **授权防拷贝（`.saplic`）**：使用我方 Ed25519 私钥签发 `.saplic`，强绑定：
   - 目标内网机器指纹（`SAP-FP-XXXXXXXXXXXXXXXX`）
   - 题包密文 SHA-256（防止换包）
   - 数据集类型（`qualified` / `refusal` / `non_refusal`）
   - 授权有效期（`expires_at`）与最大运行次数（`max_runs`）
3. **不落盘明文**：上传校验与任务执行均在内存中解密，校验结束或任务完成后立即清零内存中的题目明文，磁盘与数据库**仅存密文包与 SHA-256 摘要**。
4. **界面与日志脱敏（盲测模式）**：Web 页面、REST API 响应、导出的结果包均**严禁返回原题明文**，仅展示 `question_id` 与 `question_sha256`。

---

## 三、标准操作流程

### 1. 获取客户内网机器指纹（现场）
```bash
# Windows
sap-eval-console.exe -fingerprint
# Linux
./sap-eval-console-linux-amd64 -fingerprint
```
（也可启动服务后，在浏览器 `http://localhost:8088` 顶部直接点击「复制」本机指纹。）

### 2. 我方内部打包加密并签发 License（严禁将 `issuer.key` 与 `sap-pack-tool` 下发客户）
```bash
# 1) 首次生成 Ed25519 密钥对（仅需执行一次；将 keys/issuer.pub 随平台分发）
sap-pack-tool.exe keygen -out-pub keys/issuer.pub -out-priv keys/issuer.key

# 2) 加密三类数据集
sap-pack-tool.exe pack -type qualified   -name "SAP-合格率测试集"   -in sample_data/qualified_sample.jsonl   -out out/qualified.sappack   -pass "YourStrongPass1!"
sap-pack-tool.exe pack -type refusal     -name "SAP-拒答率测试集"   -in sample_data/refusal_sample.jsonl     -out out/refusal.sappack     -pass "YourStrongPass2!"
sap-pack-tool.exe pack -type non_refusal -name "SAP-非拒答率测试集" -in sample_data/non_refusal_sample.jsonl -out out/non_refusal.sappack -pass "YourStrongPass3!"

# 3) 为目标机器指纹签发离线 License（有效期 7 天，最多运行 10 次）
sap-pack-tool.exe license -priv keys/issuer.key -fp SAP-FP-XXXXXXXXXXXX -pack out/qualified.sappack   -days 7 -max-runs 10 -out out/qualified.saplic
sap-pack-tool.exe license -priv keys/issuer.key -fp SAP-FP-XXXXXXXXXXXX -pack out/refusal.sappack     -days 7 -max-runs 10 -out out/refusal.saplic
sap-pack-tool.exe license -priv keys/issuer.key -fp SAP-FP-XXXXXXXXXXXX -pack out/non_refusal.sappack -days 7 -max-runs 10 -out out/non_refusal.saplic
```

### 3. 启动离线测试平台（现场）
- Windows：运行 `start.cmd`
- Linux：`chmod +x sap-eval-console-linux-amd64 start.sh && ./start.sh`
- 浏览器访问：`http://localhost:8088/`

### 4. 数据集上传 REST API（支持外部脚本/CI 推送）
```bash
curl -X POST http://localhost:8088/api/datasets/upload \
  -F "dataset_type=refusal" \
  -F "passphrase=YourStrongPass2!" \
  -F "file=@out/refusal.sappack" \
  -F "license=@out/refusal.saplic"
```
`dataset_type` 取值：`qualified` | `refusal` | `non_refusal`。

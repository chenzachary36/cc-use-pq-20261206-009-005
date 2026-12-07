# Service Disclosure Relay 售后资料安全中继

跨区域的经销店和维修服务商需要交换零部件申请、维修分类和质保资料。同一件资料的交付由两个真实有效的决定共同支持：来源店所属地区批准哪些字段可以发出（出口侧），接收方所在地区依本地办理用途独立批准哪些字段可以入库（进口侧）。两侧各自维护政策版本和案件许可，取件范围是两侧当前有效批准的交集。中继只依据当前交集生成可交付的资料投影。经销店用自己的签名密钥确认原来件；接收方需要用自己的账户领用，在有效的短期租约内获取投影并提交签名收据。任一侧政策收紧、许可撤回、案件结束或账户停用都会终止相关未确认的交付，另一侧的状态不被覆盖。有合法确认的历史记录及其当时依据仍可溯源。

项目只办理结构化的售后资料通信，不连接车辆或控制车辆。内置测试使用合成经销店、零部件、参考号和临时生成密钥。区域和用途规则由馆方或企业合规人员根据实际合同配置，程序仅执行已登记的规则。字段分类依赖经销店正确填写，审核者应核实允许的自由文本字段是否涵盖适当内容。

## 运行环境

运行时固定为 Node.js 22.23.4 和 npm 10.9.9，使用内置 HTTP、SQLite、AES-256-GCM、Ed25519 及 HMAC-SHA256。使用 `npm test` 运行测试，`npm run build` 检查语法，`npm run acceptance` 执行真实的双侧分别核准、部分先行交付、补齐授权、单侧收紧、重新发件和重启验收。

通过进程管理器提供两个独立的本地随机秘密：`RELAY_MASTER_KEY` 是 32 字节的 base64url 密钥，`RELAY_ADMIN_TOKEN` 是至少 32 字符的高熵 base64url 凭据。二者分别用于加密/审计承诺与管理员身份，重新启动时使用相同值。运行 `npm start` 启动本地服务。数据库路径由 `RELAY_DB` 设置，默认 relay.sqlite，端口由 `RELAY_PORT` 设置，默认 8080。

服务只在 127.0.0.1 监听。跨机使用时应由可信 HTTPS 反向代理承担传输加密和服务器身份认证，保留认证头、Content-Type 及 X-Relay-Lease；不要将请求正文、Authorization 或租约写入代理访问日志。数据库、备份及密钥应分别放在受保护目录。提供的客户端仅接受 HTTPS 或本地回环 HTTP，拒绝跳转和超大响应。服务器对正文大小和请求时限作限制。原文与投影加密保存，案件不含真实车辆标识，主题字段使用无个人含义的参考号。数据库的操作元数据（角色、用途、时间、字段名等）仍是受保护数据。

## 接口与权限

JSON 请求须使用 application/json，并提供相应角色的 `Authorization: Bearer <token>`。管理员登记角色，返回凭据仅供该角色保存。经销店和接收方提供各自的 Ed25519 公钥，采用 SPKI DER 的 base64url 编码。地区限 eu-west、eu-central 和 asia。审核员登记时必须声明所属地区（无密钥），只能办理本地区的出口侧（来源区）或进口侧（目标区）决定；审计员无地域及密钥。所有标识符由小写字母、数字和连字符组成，以字母开头，最长 48 字符。时间为 Unix 毫秒。

| 访问角色 | 方法和接口 | 参数及行为 |
| --- | --- | --- |
| admin | POST /v1/actors | id、kind；dealer 和 partner 还需 region、publicKey；approver 还需 region；auditor 无地域及密钥 |
| admin | POST /v1/actors/{id}/pause | reason，永久停用角色并取消受影响的待确认交付 |
| approver | POST /v1/policies | side（export 或 import）、purpose、source、target、expectedRevision、fields、maxSeconds、maxDeliveries；出口侧要求审核员地区等于 source，进口侧要求等于 target |
| 管理员、审核员、审计员 | GET /v1/policies | 查询全部政策修订；/v1/policies/{id}/impact 查看具体修订涉及的许可及交付计数 |
| dealer | POST /v1/cases | id、partner、purpose、subject，发起限定接收方与用途的实际案件 |
| 有权参与者 | GET /v1/cases/{id} | 案件信息、两侧许可状态、当前交集与各自待办字段、交付计数 |
| dealer | POST /v1/cases/{id}/close | reason，关闭案件及待确认交付 |
| approver | POST /v1/permissions/preview | case、fields、seconds，分别预览两侧当前可批范围、现有许可、交集与待另一侧处理的字段，不发放许可 |
| approver | POST /v1/permissions | case、policy、fields、seconds，将本侧当前政策中获批字段授予确切案件；许可侧别取自政策 |
| approver | POST /v1/permissions/{id}/revoke | reason，撤回本侧特定许可 |
| dealer | POST /v1/submissions | 经销店的签名正文与签名，提交并生成待交付投影 |
| dealer、approver、auditor | GET /v1/submissions/{id} | 原来件标识和递送记录，不返回原始内容 |
| dealer | POST /v1/submissions/{id}/reissue | exportPermission、importPermission，明确根据当前两侧许可重发已保留原件的合规新投影 |
| dealer | POST /v1/deliveries/{id}/withdraw | reason 为 submitted_in_error、no_longer_needed 或 incorrect_record，撤回未确认的一条交付 |
| 有权参与者 | GET /v1/deliveries/{id} | 元数据、两项批准标识、交付状态、响应准备时点和回执摘要 |
| 有权参与者 | GET /v1/cases/{id}/history | 分页查询实际提交及交付历史，参数 after 为序号，limit 最多 100 |
| partner | GET /v1/queue | 接收方自己的待确认交付，limit 最多 100 |
| partner | POST /v1/queue/{id}/offer | 签发或复用该交付的有效租约 |
| partner | GET /v1/queue/{id}/payload | 通过 X-Relay-Lease 头取获准投影 |
| partner | POST /v1/queue/{id}/release | lease，释放未完成租约，允许领取新租约 |
| partner | POST /v1/receipts | 设备签名确认，绑定接收方、租约、投影摘要和实际字段 |
| dealer、partner、approver、auditor | GET /v1/receipts/{id} | 有权参与者查询已确认回执及当时的两项批准 |
| auditor、admin | GET /v1/audit | after 和 limit 分页，查询有序审计证据 |
| auditor、admin | GET /v1/audit/verify 或 /v1/integrity | 校验审计链、原来件、投影、权限及收据一致性 |

## 字段合同和签名

用途 repair 至少需要 model、fault，可以授权 mileageBand 和 shopNote。parts 需要 model、part、quantity。warranty 至少需要 model、purchaseMonth，可以授权 fault、mileageBand、customerRef 和 shopNote。fault 使用 cosmetic、wear、fit 或 unknown。mileageBand 使用 under-1000、1000-10000 或 over-10000。purchaseMonth 使用 YYYY-MM 格式，quantity 在 1 到 1000 之间。model、part、customerRef 采用无个人含义的标识符。shopNote 为受限长度的一行文本。源来件可包含完整字段集合，但投影只包含实际存在且双侧均许可的字段，不对其它字段提供值。

每个（侧别、用途、来源区、目标区）组合独立维护政策修订：第一版的 expectedRevision 为 0，更新使用本侧当前修订号；一侧发布新修订不影响另一侧的版本与许可状态。政策第一版之后，旧修订即刻失去发放资格，审核员按新的实际范围重新发放本侧许可。每个案件每侧至多一个有效许可，许可限定持续时间、投影次数及案件用途。交付的取件范围是出口侧与进口侧当前有效许可的字段交集；交集满足用途最低必需字段即可先行交付，尚未得到另一侧同意的字段不会搭车。每次任一侧政策变化或许可失效后，依据该侧批准的未确认投影不再可下载，取消原因注明失效侧别；已经确认的旧记录不修改，交付始终记录当时使用的两项批准标识。许可不自动把旧来件变成新授权，只有发件人明确重新发送并指明当前两项许可，才使用其交集生成另一个独立投影。

提交的信封包含 body 和 signature。body 由 schema: 1、case、从 1 开始的 ordinal 和 record 组成。每个案件的序号严格递增，同一序号支持同正文重试。签名采用 `src/contracts/crypto.js` 的 signature 函数，域为 submission。原文为 UTF-8 的 service-disclosure/v1/submission、换行以及规范 JSON，对象键排序，数组保持顺序。投影承诺由中继用 HMAC-SHA256 计算，绑定新生成的交付标识、两项许可、原来件、接收方及投影内容，避免把低熵原字段直接作为公开摘要。原件签名会留存并在完整性检查时核验。

取件租约默认 30 秒，不会晚于两项授权中较早的截止。接收方只可在有效租约内取对应的投影内容。确认的正文包括 schema: 1、delivery、lease、recipient、digest、fields。使用 receipt 签名域和该接收方 Ed25519 私钥。中继验证准确投影和当前双侧授权，并保存确认时点。同一确切正文重试会返回原收据，只作历史确认。归属字段与摘要不允许变更。响应准备表示服务端已准备发送，不能证明对方收到。经销店仍需根据签名回执了解接收结果，撤销不会回收接收方此前已获得的字节。

## 经销店和接收方客户端

客户端配置 JSON 包含 address、actor 和 privateKeyPath，接收方还需 inbox。相对路径从配置文件所在目录解析。私钥使用 Ed25519 PEM 格式，由对应服务商自行保管。通过进程管理器传入 `RELAY_ACTOR_TOKEN`，接收方另使用自身 32 字节 base64url 的 `RELAY_INBOX_KEY`。使用私有目录和单个写入客户端进程管理收件箱。

执行 `node src/client/cli.js 配置文件 submit 案件号 序号 来件文件` 以经销店身份签名发送。接收方使用同样入口和 queue、receive 或 stored 动作。queue 查询待接收标识，receive 接收指定交付并完成确认，stored 查询该客户端已确认的本地投影。客户端检查响应中标识、哈希、租约和字段契约，将投影及拟签回执加密后原子持久保存，随后发送回执。丢失确认响应后重试，会优先补交原证据；旧租约无效且该交付仍可用时重新办理领取。客户端 stored 返回已收到的历史结果，合法使用和后续删除由接收方按照原授权及自身资料生命周期管理。

审计链采用带密钥的前序承诺，启动时同时验证审计、加密内容、字段投影和回执归属。管理员应定期在独立受保护介质上留存审计链末端序号及承诺，才能检查尾部整体丢失。程序需要操作系统权限、可信时钟、HTTPS 与正确的密钥保管制度共同保护。

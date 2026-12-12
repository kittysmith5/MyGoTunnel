# alpha 51080 优化记录

范围为 `feat/alpha-utls-connection-code`，TCP和UDP继续由TLS/TCP承载；LA/61080的QUIC属于独立分支。51080是部署入口标识，客户端缺省监听仍为127.0.0.1:1080。本文是改动索引，完整参数、日志口径及维护约束见[README](../README.md)和[AGENTS](../AGENTS.md)。

## 本轮变化

| 问题 | 实现与边界 |
|---|---|
| 补池与业务同时新建连接冲击入口 | 每进程共享握手调度，前台优先、同类FIFO；每条socket独立申请，AUTH OK释放，池命中绕过 |
| 少量定时请求维持全池 | adaptive-idle默认true；30秒窗口不超过2次Take进入低需求，每30秒减1至max(1,IdleSize)，第3次取用恢复正常size |
| setup取消恰逢交接 | 停止并join取消回调、复查context；取消返回根错误并清空Conn/Reader/Entry，成功交接保留预读并解除setup关闭权 |
| 无法区分旧备用故障与冷拨号 | 记录备用READY年龄、端点与固定fallback原因/阶段，后续尝试不覆盖；ACK仍2秒，不重放应用负载 |
| 日志混合后台与前台等待 | 增加节点DNS/TCP分项、foreground/background_auth和relay首数据计时，保留旧total口径 |
| 一次拨号失败被统计两次 | dial失败附错误回复失败字段，只产生一条根failed；清理错误不能覆盖真实拨号错误码/errno |
| 系统DNS长时间临时失败 | 显式备用解析器与DNS阶段期限，仍共享原拨号预算，不缓存地址、不强制IPv4 |
| 公网SOCKS返回内网UDP地址 | 可配置广告host和固定UDP端口范围；只改回复，不改变绑定、来源过滤或路由器规则 |
| 大目标挤占客户端UDP上行 | 同一总预算内按目标轮转，低积压流可淘汰最大积压流旧包，不抢占已经开始的TLS写入 |

## 2026-12-07 增量

池管理从固定100ms轮询改为单个可复用期限定时器，计算续期、共享重试、需求窗口与收缩的下一期限，最长30秒复查。Take、fill和guard变化仍立即唤醒；默认45秒TTL、fresh keeper、退避、容量及握手策略不变。它减少管理器空转，不承诺线上时延收益；模拟70秒只有2次timer唤醒的用例使用2分钟测试TTL，不能解释为默认配置的总唤醒次数。

客户端setupwatch清理保留真实目标结果、拨号错误与父context取消，次生原因只加固定`setup_watch_close_reason`，详细错误在DEBUG。完整非SOCKS5版本greeting返回固定`ErrNotSOCKS5`并归类`socks_protocol`，保留原错误文本；WARN级别、认证/EOF/超时边界和观察器失败率统计不变。

两端UDP结束日志增加完整读帧数/字节/资源丢弃/最大帧，以及结束时的长度头与正文进度。`udp_tunnel_read_bytes`只累计完整正文，含SOCKS头、不含2B前缀；完整消费的资源丢弃帧也计入frames/bytes/max，partial单列。state为boundary/prefix/body/discard/invalid，只描述本地TLS明文分帧。`udp_tunnel_write_bytes`含framing及错误前部分写入，是Conn.Write接受量，不是ACK或送达量；只在worker退出并join后读统计，不增加读帧热路径分配、逐帧定时器或日志。完整字段表见README。

客户端UDP ready及结束还记录`udp_source_tcp_peer_ip_allowed`（只检查允许IP集合、不检查端口）、`udp_relay_advertisement`（control_local/explicit）与`udp_relay_port_range_configured`。这些字段区分来源声明和入口配置，没有自动切换nat、放宽来源过滤或建立公网映射；零收包不能直接归因来源过滤。运行日志中的真实地址和采样明细不进入仓库文档。

本轮全量普通测试、race、vet和构建通过，新增真实TLS截断帧进度、缓冲归还、部分写字节、客户端根错误及期限唤醒回归，原读帧热路径零分配断言保留。既有NAT来源正确性测试曾在并发套件中超过1秒等待，其现场显示合法包完整往返且本地UDP写入成功、无队列拒绝；测试等待统一到fixture的3秒并保留失败诊断，生产期限与断言不变。这不构成生产大UDP故障已修复或公网性能已改善的证据，本轮没有部署变更。

## 默认值与配置

客户端新增flag默认值：

```sh
./client -config /etc/mygotunnel/client.json \
  -handshake-rate 16 -handshake-burst 8 \
  -handshake-concurrency 8 -handshake-background 2 \
  -handshake-queue 256 -handshake-max-wait 10s \
  -pool-adaptive-idle=true
```

排队与节点TCP/TLS共享原15秒远端建连预算，并受38秒整体setup限制。多进程共用出口或服务端限额更紧时仍需统一规划。关闭adaptive-idle并保持idle-size=0才恢复正常size固定下限；pool-max=0只禁止向上扩张。45秒TTL上限、fresh keeper、硬容量、失败退避和已交接连接所有权不变。Go结构体Options.AdaptiveIdle零值仍为false，与CLI默认不同。

服务端可选JSON片段，解析器地址是文档占位值，需替换：

```json
{
  "dns_fallback_servers": ["192.0.2.53:53"],
  "dns_stage_timeout_ms": 1500
}
```

默认使用系统解析器，临时 DNS 错误最多在 100ms 后重试一次。备用列表最多 4 个唯一字面量 IP:数字端口，启用后阶段期限缺省为 1500ms。DNS 超时或临时失败时立即切换解析器，全部尝试共享原 TCP 10 秒、UDP 5 秒目标预算。DNS 完成会停止并 join 阶段计时。总期限耗尽时同时保留 DNS 超时和总期限原因。

冷连日志的 `horder`、`hcap`、`hrate` 分别记录排在其他请求之后、等并发名额和等限速令牌的时间。每段等待按首次检查时的首个阻塞条件记账，可能短于完整的 `hwait`。

从公网机器运行 `python3 scripts/probe_socks_udp.py relay.example.invalid 51080 --public --auth`。脚本通过交互输入认证，报告 SOCKS 回应的中继、地址是否可在公网使用，以及一条 UDP DNS 请求是否完整返回。对于内网对照，省略 `--public`。

PrepareOptions每run编译并共享标准net.Resolver给TCP/UDP，保留并发相同查找合并singleflight，不新增正/负缓存。该策略不改变客户端节点或SOCKS来源DNS，也不能借证书SIGHUP热更新；证书轮换仍拒绝其他已识别配置变化。

客户端公网UDP入口JSON片段，域名同样需替换：

```json
{
  "udp_advertise_host": "relay.example.invalid",
  "udp_relay_port_min": 20000,
  "udp_relay_port_max": 20031,
  "udp_source_policy": "nat"
}
```

广告host必须配有界端口范围，只替换BND.ADDR，回复实际绑定端口。需显式把公网同一UDP范围同号转发到客户端机器，TCP SOCKS入口规则单独配置；每association占一端口。域名按ATYP=0x03原样交给应用解析，不保证手机立即刷新DDNS或IPv4优先。nat仅是示例选择，默认仍strict；nat仍约束为SOCKS TCP对端IP并固定合法首包端点，不允许任意IP或端口迁移。

## 读数与验收

node_dns/node_tcp是原tcp_duration分项，不能重复相加；pool hit前台没有新握手。foreground在池命中时从收到完整命令后开始，旧setup_duration仍包含后台auth，分析分位数时不能混用。first_up/down是relay入口到数据可供复制，不是HTTP TTFB/应用RTT或送达时间，预读可能立即触发；DEBUG最多每方向一条事件。

UDP客户端上行仍受256包、默认1MiB/250ms和进程资源预算约束，同目标顺序保留。request_fair_evictions也计入queue_full_drops/dropped_datagrams，不可相加；request_peak_flows只表示非空流峰值。轮转不是字节公平，批次、部分帧、TLS/TCP重传等待仍然存在。

2026-11-14改动的本地全量Go测试、race、vet及构建通过；覆盖取消交接、限速与优先级、legacy逐socket计数、ACK回退、预读/半关闭、低需求续期、DNS预算/共享解析器、UDP广告来源约束和队列回收。这是此前版本的验证记录，不能替代12月增量的回归，也不替代公网双机对照或48～72小时使用观察；本文不声明已部署或线上性能提升。

## 2026-12-12 首包与建连观察

TCP 转发日志记录隧道第一笔写入的耗时、成功写入字节数与错误标记。Linux 上另采样进入转发至读到隧道第一笔数据之间的 TCP 重传次数增量、RTT、未确认段数。未读到数据时尝试在结束补采。首次写入成功只表示 TLS 接受数据。双方从 TLS 会话导出唯一的 `tunnel_id` 用于日志关联，支持现有协议消息；发生预连接回退时记录最终建立的隧道。

自适应预连接池在相隔两秒内第二次取用时尝试补至两条，保持临时下限 90 秒。现有池上限、第三次取用的普通扩容和后台握手限制继续生效。相邻请求在补池完成前仍可能走冷连接。

`observe.py` 保留旧聚合，新增按 TCP/UDP 和预连接结果分组的建连、首个上行至下行间隔、前台排队及 DNS 回退结果。服务端分组建连读前台字段。每个观察进程仍按 systemd unit 采集，共用服务端入口时可用 `tunnel_id` 对齐两边原始日志。

客户端可用 `tcp_mss` 对照同一公网路径。默认 0 使用系统策略，Linux 上支持显式设为 536–1460；仅影响发往节点的新 TCP 连接，包括预连接。服务端的 `dns_stage_timeout_ms` 可在隔离实例中对照 800 和 1500 毫秒。使用相同目标和请求序列并记录样本数、错误率和分位数。

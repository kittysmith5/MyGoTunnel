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

默认不配置备用、不联系新增解析器；UDP接入统一helper后也具有最多一次100ms后的临时DNS重试。备用列表最多4个唯一字面量IP:数字端口；启用后阶段期限0/缺省为1500ms，非零100～10000ms，不能单独配置非零期限。只有DNS超时/临时失败可切换，NXDOMAIN/TCP失败/父期限耗尽不切换；全部尝试和退避共用原TCP10秒/UDP5秒目标预算。DNS完成会停止并join阶段计时，不能误取消后续TCP。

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

本地全量Go测试、race、vet及构建通过；覆盖取消交接、限速与优先级、legacy逐socket计数、ACK回退、预读/半关闭、低需求续期、DNS预算/共享解析器、UDP广告来源约束和队列回收。这些检查不替代公网双机对照或48～72小时使用观察；本文不声明已部署或线上性能提升。

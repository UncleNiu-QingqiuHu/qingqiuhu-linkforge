//! 端口 / 服务知识库与风险分级规则。
//!
//! 报告能否「带详细说明」取决于这里：每个开放端口不仅有 Nmap/fscan 的原始识别结果，
//! 还会补上服务用途、常见风险、加固建议与风险等级；规则只做基于端口号与服务名的
//! 通用判断，最终结论仍由使用方结合资产用途核实。

use qqhu_core::{FscanServiceInfo, RiskLevel};

pub struct PortKnowledge {
    pub port: u16,
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub risk: RiskLevel,
    pub description: &'static str,
    pub risk_reason: &'static str,
    pub advice: &'static str,
}

use RiskLevel::*;

static TABLE: &[PortKnowledge] = &[
    PortKnowledge {
        port: 21,
        name: "FTP 文件传输",
        aliases: &["ftp"],
        risk: High,
        description: "FTP 用于在客户端与服务器之间传输文件，传统实现以明文传输账号口令与数据内容，且常见匿名登录与目录遍历配置错误。",
        risk_reason: "明文认证与数据传输可被链路嗅探直接获取口令，若同时开放匿名写入还可能被植入恶意文件。",
        advice: "改用 SFTP 或 FTPS 替代明文 FTP，关闭匿名登录，限制可访问来源地址，核查是否存在弱口令并升级到受支持的版本。",
    },
    PortKnowledge {
        port: 22,
        name: "SSH 远程登录",
        aliases: &["ssh"],
        risk: Medium,
        description: "SSH 提供加密的远程命令执行与文件传输通道，是 Linux/Unix 设备与网络设备最常见的管理入口。",
        risk_reason: "管理通道暴露在可访问网段时容易成为口令爆破与版本漏洞利用的目标，弱口令或允许口令登录会显著放大风险。",
        advice: "优先使用密钥认证并禁用口令登录，限制管理来源网段，禁止 root 直接登录，开启登录失败锁定并及时升级 OpenSSH。",
    },
    PortKnowledge {
        port: 23,
        name: "Telnet 远程登录",
        aliases: &["telnet"],
        risk: High,
        description: "Telnet 以明文方式提供远程终端登录，账号、口令与操作内容均不加密，常见于老旧网络设备与工控设备。",
        risk_reason: "明文协议可被直接嗅探凭据并接管设备，历史上也多次出现远程代码执行类漏洞。",
        advice: "关闭 Telnet 并改用 SSH 管理，无法替换的旧设备应隔离开并限制管理来源，同时完成默认口令与固件版本核查。",
    },
    PortKnowledge {
        port: 25,
        name: "SMTP 邮件服务",
        aliases: &["smtp"],
        risk: Low,
        description: "SMTP 用于邮件服务器之间的邮件投递与客户端提交，暴露在公网时通常是邮件系统的正常组成部分。",
        risk_reason: "配置不当可能导致开放中继被用于垃圾邮件投递，或通过 VRFY/EXPN 泄露内部账号信息。",
        advice: "关闭开放中继并启用认证，限制可投递来源，禁用不必要的诊断命令，确认邮件服务器版本已打补丁。",
    },
    PortKnowledge {
        port: 53,
        name: "DNS 域名解析",
        aliases: &["domain", "dns"],
        risk: Low,
        description: "DNS 提供域名与 IP 地址的解析服务，常见实现包括 BIND、Unbound、Windows DNS 与各类内部解析服务。",
        risk_reason: "对任意来源开放递归解析可能被用作 DNS 放大攻击，区域传送未限制会泄露内网域名与主机记录。",
        advice: "限制递归查询来源并关闭开放递归，禁止未授权的区域传送，及时升级解析软件并启用响应速率限制。",
    },
    PortKnowledge {
        port: 80,
        name: "HTTP Web 服务",
        aliases: &["http", "www"],
        risk: Low,
        description: "HTTP 以明文提供 Web 页面、接口与管理后台，是业务系统对外暴露最普遍的服务入口之一。",
        risk_reason: "明文传输可被中间人窃听或篡改，管理后台、弱口令、目录遍历与组件漏洞都可能由此被利用。",
        advice: "启用 HTTPS 并强制跳转，梳理并下线非必要管理后台与测试页面，核对组件版本与弱口令，限制高危接口的访问来源。",
    },
    PortKnowledge {
        port: 110,
        name: "POP3 邮件收取",
        aliases: &["pop3"],
        risk: Medium,
        description: "POP3 用于客户端从邮件服务器下载邮件，明文版本 POP3 的认证过程不加密。",
        risk_reason: "明文认证可被嗅探获得邮箱口令，弱口令也可能被在线爆破。",
        advice: "改用 POP3S（995）或 IMAPS（993）等加密方式，禁用明文认证，限制来源地址并启用登录失败保护。",
    },
    PortKnowledge {
        port: 111,
        name: "rpcbind / portmap",
        aliases: &["rpcbind", "sunrpc"],
        risk: Medium,
        description: "rpcbind 为 NFS 等基于 RPC 的服务提供端口映射，查询该端口可枚举主机上开放的 RPC 服务。",
        risk_reason: "未授权查询可泄露服务清单并配合 NFS 等漏洞利用，历史上存在 rpcbind 放大攻击风险。",
        advice: "若非必需则关闭 rpcbind，或通过防火墙限制为可信管理地址访问，禁用 UDP 映射查询并保持补丁更新。",
    },
    PortKnowledge {
        port: 135,
        name: "Microsoft RPC (MSRPC)",
        aliases: &["msrpc", "msrpc-epmap"],
        risk: Medium,
        description: "135 端口承载 Windows 的 RPC 端点映射器（EPMAP），大量 Windows 系统组件与域管理功能依赖它。",
        risk_reason: "对不可信网段开放会暴露 Windows 内部接口，历史上多个蠕虫与远程漏洞利用链均涉及 RPC 服务。",
        advice: "在边界与横向网段限制 135 端口访问，仅允许受控管理网段，及时安装 Windows 安全补丁并开启主机防火墙。",
    },
    PortKnowledge {
        port: 137,
        name: "NetBIOS 名称服务",
        aliases: &["netbios-ns"],
        risk: Medium,
        description: "NetBIOS 名称服务用于旧式 Windows 局域网的主机名解析与浏览，通常与 138、139 端口配套出现。",
        risk_reason: "可泄露主机名、域信息与共享线索，是内网信息收集的常见来源，且易被名称投毒攻击利用。",
        advice: "在非必要的网段禁用 NetBIOS over TCP/IP，阻断 137–139 的跨网段访问，并限制 445 端口的可达范围。",
    },
    PortKnowledge {
        port: 138,
        name: "NetBIOS 数据报服务",
        aliases: &["netbios-dgm"],
        risk: Medium,
        description: "NetBIOS 数据报服务用于局域网内的无连接名称广播与消息传递，属于传统 Windows 文件与打印共享体系的一部分。",
        risk_reason: "可被用于主机信息枚举与广播投毒，跨网段暴露通常意味着主机防火墙或网络隔离策略不够严格。",
        advice: "非必要网段禁用 NetBIOS over TCP/IP，使用分段与访问控制列表限制广播和跨网段访问。",
    },
    PortKnowledge {
        port: 139,
        name: "NetBIOS 会话服务",
        aliases: &["netbios-ssn"],
        risk: Medium,
        description: "139 端口提供 NetBIOS 会话服务，是传统 SMB 文件共享在 NetBIOS 上的承载端口，也常用于共享枚举。",
        risk_reason: "共享目录枚举、账户信息泄露与空会话探测都可能经由此端口，与 445 端口共同构成 SMB 暴露面。",
        advice: "关闭非必要的主机共享，禁用 NetBIOS over TCP/IP，限制 139/445 仅对可信网段开放并核查共享权限配置。",
    },
    PortKnowledge {
        port: 143,
        name: "IMAP 邮件访问",
        aliases: &["imap"],
        risk: Medium,
        description: "IMAP 用于邮件客户端在线访问与同步邮件文件夹，明文版本在认证阶段暴露凭据。",
        risk_reason: "明文认证可被嗅探获取邮箱口令，弱口令账号也可能遭受在线爆破。",
        advice: "改用 IMAPS（993）加密访问，禁用明文认证，限制可访问来源并对异常登录启用告警。",
    },
    PortKnowledge {
        port: 161,
        name: "SNMP 简单网络管理",
        aliases: &["snmp"],
        risk: Medium,
        description: "SNMP 用于网络设备、服务器与打印机的状态监控与配置管理，常见默认团体字（public/private）配置错误。",
        risk_reason: "使用默认团体字可读取设备配置、接口与路由信息，甚至写入配置；SNMPv1/v2c 明文传输且可能被用于放大攻击。",
        advice: "改用 SNMPv3 并启用认证与加密，修改默认团体字，限制管理来源地址，关闭不必要的写权限。",
    },
    PortKnowledge {
        port: 389,
        name: "LDAP 目录服务",
        aliases: &["ldap"],
        risk: Medium,
        description: "LDAP 为目录服务提供查询与认证接口，常见于域控与统一身份管理场景，明文 LDAP 可被嗅探。",
        risk_reason: "匿名查询可能泄露组织架构、用户与主机信息，明文认证可被嗅探，弱口令可被爆破。",
        advice: "禁用匿名绑定，启用 LDAP over TLS（636 或 StartTLS），限制查询来源并核查账号口令策略。",
    },
    PortKnowledge {
        port: 443,
        name: "HTTPS Web 服务",
        aliases: &["https", "ssl", "https-alt"],
        risk: Low,
        description: "HTTPS 在 TLS 保护下提供 Web 页面、接口与管理控制台，是当前业务系统最主流的加密访问入口。",
        risk_reason: "传输加密不等于应用安全，管理后台暴露、弱口令、组件漏洞与过期证书仍会带来实际风险。",
        advice: "核查证书有效期与协议版本，下线非必要管理入口，确认业务组件版本与鉴权机制，限制高危接口的访问来源。",
    },
    PortKnowledge {
        port: 445,
        name: "SMB 文件共享",
        aliases: &["microsoft-ds", "smb", "netbios-ssn"],
        risk: High,
        description: "445 端口承载 SMB 协议，用于 Windows 文件与打印共享、域内认证与远程管理，是企业内网最关键的协议之一。",
        risk_reason: "SMB 暴露面长期是蠕虫与勒索病毒横向传播的主要通道，空会话枚举、弱口令、永恒之蓝等漏洞利用均由此进入。",
        advice: "在边界与不可信网段彻底阻断 445，关闭 SMBv1 并启用 SMB 签名，收紧共享权限与本地管理员口令，及时安装系统补丁。",
    },
    PortKnowledge {
        port: 465,
        name: "SMTPS 邮件提交",
        aliases: &["smtps", "submissions"],
        risk: Low,
        description: "465 端口提供基于 SSL/TLS 的 SMTP 邮件提交，用于客户端认证后发送邮件。",
        risk_reason: "主要风险在于弱口令与邮件账号被用于垃圾邮件投递，配置不当也可能暴露内部邮件结构。",
        advice: "启用强口令与登录失败保护，限制可提交来源，确认证书有效并关闭不必要的邮件诊断功能。",
    },
    PortKnowledge {
        port: 514,
        name: "Syslog 日志服务",
        aliases: &["syslog"],
        risk: Low,
        description: "514 端口接收 Syslog 日志，常用于将网络设备与服务器的运行日志汇总到日志服务器，传统 UDP 514 不加密。",
        risk_reason: "未限制来源的日志接收可能被伪造日志或灌水淹没，日志中也可能包含敏感信息。",
        advice: "限制日志发送来源到受控资产，优先采用加密传输（如 Syslog over TLS），对日志服务器设置容量与告警策略。",
    },
    PortKnowledge {
        port: 587,
        name: "SMTP 邮件提交（STARTTLS）",
        aliases: &["submission"],
        risk: Low,
        description: "587 端口用于邮件客户端通过 STARTTLS 向邮件服务器提交待发送邮件。",
        risk_reason: "主要风险为账号弱口令与开放中继配置错误，被利用后可能产生垃圾邮件。",
        advice: "要求认证并关闭开放中继，强制 STARTTLS，限制来源并启用异常发送行为告警。",
    },
    PortKnowledge {
        port: 631,
        name: "IPP 打印服务",
        aliases: &["ipp", "ipp-over-tls"],
        risk: Low,
        description: "IPP（Internet Printing Protocol）用于网络打印机的任务提交与状态查询，常见于 CUPS 与网络打印机。",
        risk_reason: "未授权访问可能查看打印队列、上传恶意打印任务或泄露打印内容。",
        advice: "关闭非必要打印服务，限制打印端口仅对受控办公网段开放，核查固件并修改默认管理口令。",
    },
    PortKnowledge {
        port: 636,
        name: "LDAPS 加密目录服务",
        aliases: &["ldaps", "ssl/ldap"],
        risk: Low,
        description: "636 端口提供基于 TLS 的 LDAP 目录服务，用于加密的目录查询与认证。",
        risk_reason: "匿名查询与弱口令绑定仍可能导致目录信息泄露，证书校验不严也会带来中间人风险。",
        advice: "禁用匿名绑定，启用强口令与登录保护，使用受信任证书并限制目录查询来源。",
    },
    PortKnowledge {
        port: 873,
        name: "rsync 文件同步",
        aliases: &["rsync"],
        risk: High,
        description: "rsync 守护进程默认监听 873 端口，用于主机间文件同步，常见未授权访问导致任意文件读取甚至写入。",
        risk_reason: "未配置认证的 rsync 模块可被直接列出并同步目录内容，写入权限可被利用来植入 SSH 密钥或定时任务。",
        advice: "为 rsync 模块配置认证与只读限制，禁止匿名列出，限制来源地址，若仅临时使用则用 SSH 隧道替代独立守护进程。",
    },
    PortKnowledge {
        port: 993,
        name: "IMAPS 加密邮件访问",
        aliases: &["imaps", "imaps/ssl"],
        risk: Low,
        description: "993 端口提供基于 TLS 的 IMAP 邮件访问，是邮件客户端较常用的安全同步方式。",
        risk_reason: "账号弱口令与客户端配置不当仍是主要风险，证书过期会影响可用性。",
        advice: "启用强口令与多因素认证，限制异常来源登录，定期核查证书有效期。",
    },
    PortKnowledge {
        port: 995,
        name: "POP3S 加密邮件收取",
        aliases: &["pop3s"],
        risk: Low,
        description: "995 端口提供基于 TLS 的 POP3 邮件收取服务。",
        risk_reason: "账号弱口令与明文协议共存仍可能导致凭据泄露。",
        advice: "启用强口令并关闭未加密 POP3，限制来源并监控异常登录。",
    },
    PortKnowledge {
        port: 1080,
        name: "SOCKS 代理",
        aliases: &["socks", "socks5"],
        risk: Medium,
        description: "1080 端口常运行 SOCKS 代理服务，可能用于内网穿透、流量转发或绕过访问控制。",
        risk_reason: "开放代理可被用作攻击跳板与流量探测入口，代理链路上的认证缺失会扩大暴露面。",
        advice: "确认代理是否为业务所需，启用认证并限制来源地址，关闭匿名转发并监控异常外联。",
    },
    PortKnowledge {
        port: 1433,
        name: "Microsoft SQL Server",
        aliases: &["ms-sql-s", "mssql"],
        risk: High,
        description: "1433 端口为 Microsoft SQL Server 的默认实例监听端口，承载数据库查询与认证。",
        risk_reason: "数据库直接暴露可被弱口令爆破与版本漏洞利用，高权限账号失陷会导致数据泄露与主机命令执行。",
        advice: "将数据库限制在应用网段内访问，禁用 sa 弱口令并启用强口令策略，及时安装补丁，必要时限制 xp_cmdshell 等高危功能。",
    },
    PortKnowledge {
        port: 1521,
        name: "Oracle 数据库监听",
        aliases: &["oracle", "oracle-tns"],
        risk: High,
        description: "1521 端口是 Oracle TNS 监听器的默认端口，客户端经此连接数据库实例。",
        risk_reason: "暴露的监听器可能被枚举实例名并遭受弱口令爆破，历史漏洞也有远程接管风险。",
        advice: "收紧监听器访问来源，禁用默认账号与弱口令，设置口令过期策略并及时安装 Oracle 安全补丁。",
    },
    PortKnowledge {
        port: 2049,
        name: "NFS 网络文件系统",
        aliases: &["nfs", "nfs_acl"],
        risk: High,
        description: "NFS 提供类 Unix 主机的远程文件共享，2049 端口承载核心协议并常配合 rpcbind 使用。",
        risk_reason: "未授权挂载可读取或篡改共享目录，root_squash 配置错误或导出范围过宽都会导致文件系统被直接接管。",
        advice: "以导出白名单限制客户端地址，启用 root_squash 与只读导出，优先使用 NFSv4 与 Kerberos，关闭跨网段访问。",
    },
    PortKnowledge {
        port: 2181,
        name: "ZooKeeper 协调服务",
        aliases: &["zookeeper"],
        risk: Medium,
        description: "2181 端口为 Apache ZooKeeper 的客户端端口，用于分布式系统的配置管理与协调，常见于大数据组件。",
        risk_reason: "未授权访问可查看甚至修改分布式配置元数据，可能进一步影响 Kafka、HBase 等上层组件。",
        advice: "启用 ACL 或 SASL 认证，限制客户端来源，关闭四字命令或禁用危险指令，避免中间件端口暴露到办公或边界网段。",
    },
    PortKnowledge {
        port: 2375,
        name: "Docker API（明文）",
        aliases: &["docker"],
        risk: Critical,
        description: "2375 端口是未加密的 Docker Remote API，允许远程创建容器、挂载宿主目录并执行命令。",
        risk_reason: "未授权访问等价于宿主机的 root 权限，攻击者可直接以特权容器挂载根目录接管主机。",
        advice: "立即关闭对外暴露的 2375，改用 2376 双向 TLS 或仅监听本机 ssh 隧道，配置防火墙与 API 访问控制。",
    },
    PortKnowledge {
        port: 2376,
        name: "Docker API（TLS）",
        aliases: &["docker-s"],
        risk: Medium,
        description: "2376 端口提供启用 TLS 的 Docker Remote API，用于受控的远程容器管理。",
        risk_reason: "证书管理或客户端授权配置不当仍可能导致容器管理权限被滥用。",
        advice: "强制双向 TLS 校验客户端证书，限制来源地址，定期轮换证书并审计 API 调用权限。",
    },
    PortKnowledge {
        port: 2379,
        name: "etcd 键值存储",
        aliases: &["etcd", "etcd-client"],
        risk: High,
        description: "2379 端口是 etcd 客户端端口，Kubernetes 集群的元数据与配置均存放在此，可能包含密钥与令牌。",
        risk_reason: "未授权访问可直接读取集群 Secret、修改配置，进而接管整个 Kubernetes 集群。",
        advice: "启用双向 TLS 认证并限制客户端来源，禁止对办公网与边界暴露，定期轮换集群证书与加密密钥。",
    },
    PortKnowledge {
        port: 3306,
        name: "MySQL 数据库",
        aliases: &["mysql", "mariadb"],
        risk: High,
        description: "3306 端口为 MySQL/MariaDB 默认监听端口，用于处理数据库客户端连接。",
        risk_reason: "数据库直接暴露在可访问网段会面临弱口令爆破与版本漏洞利用，root 远程登录配置更会放大风险。",
        advice: "限制数据库仅对应用服务器开放，禁止 root 远程登录并启用强口令，升级到受支持版本，开启审计日志。",
    },
    PortKnowledge {
        port: 3389,
        name: "RDP 远程桌面",
        aliases: &["ms-wbt-server", "rdp"],
        risk: High,
        description: "3389 端口是 Windows 远程桌面协议（RDP）的默认端口，用于图形化远程管理服务器与终端。",
        risk_reason: "RDP 是弱口令爆破与勒索病毒入侵的高频入口，历史漏洞（如 BlueKeep）可导致远程代码执行。",
        advice: "通过 VPN 或跳板机访问，启用网络级认证（NLA）与多因素认证，限制来源地址，修改默认端口不能替代访问控制，并及时打补丁。",
    },
    PortKnowledge {
        port: 5432,
        name: "PostgreSQL 数据库",
        aliases: &["postgresql", "postgres"],
        risk: High,
        description: "5432 端口为 PostgreSQL 数据库默认端口，负责客户端连接与查询处理。",
        risk_reason: "数据库直接暴露会被弱口令爆破与已知漏洞针对，trust 认证配置错误可能导致免口令登录。",
        advice: "在 pg_hba.conf 中限制允许访问的来源网段，禁用默认弱口令，及时升级数据库，对敏感数据启用审计。",
    },
    PortKnowledge {
        port: 5900,
        name: "VNC 远程桌面",
        aliases: &["vnc", "rfb"],
        risk: High,
        description: "5900 起为 VNC 远程桌面服务端口，用于跨平台图形化远程控制，常见无口令或弱口令配置。",
        risk_reason: "VNC 默认口令验证较弱且常无失败锁定，暴露在网络中容易被直接接管桌面，部分实现存在认证绕过漏洞。",
        advice: "为 VNC 设置强口令并限制来源，优先经 SSH 隧道或 VPN 访问，禁用匿名访问并升级到受支持版本。",
    },
    PortKnowledge {
        port: 5985,
        name: "WinRM（HTTP）",
        aliases: &["wsman"],
        risk: High,
        description: "5985 端口为 Windows 远程管理（WinRM）的 HTTP 监听端口，使 PowerShell Remoting 可远程执行命令。",
        risk_reason: "凭据泄露或配置不当可被用于横向移动执行命令，HTTP 传输缺少传输层加密还可能被 NTLM Relay 利用。",
        advice: "启用 HTTPS 监听（5986）并禁用 HTTP，限制管理来源，启用消息级加密，结合强口令与凭据保护策略。",
    },
    PortKnowledge {
        port: 5986,
        name: "WinRM（HTTPS）",
        aliases: &["wsmans"],
        risk: Medium,
        description: "5986 端口提供基于 TLS 的 WinRM 远程管理服务。",
        risk_reason: "虽然传输加密，但管理凭据失陷后仍可用于远程执行命令与横向移动。",
        advice: "限制管理来源到受控网段，启用强口令与多因素认证，定期轮换证书并审计 WinRM 日志。",
    },
    PortKnowledge {
        port: 6379,
        name: "Redis 缓存数据库",
        aliases: &["redis"],
        risk: Critical,
        description: "6379 端口为 Redis 默认端口，常被用作缓存、会话存储与消息队列。",
        risk_reason: "未授权访问或弱口令可导致任意数据读写，攻击者可写入 SSH 公钥、定时任务或 WebShell 进而接管主机，也是挖矿木马的高频目标。",
        advice: "立即限制 Redis 仅监听内网或本机并配置防火墙，启用强口令与 ACL，以非 root 运行，禁用或重命名危险命令，及时升级版本。",
    },
    PortKnowledge {
        port: 6443,
        name: "Kubernetes API Server",
        aliases: &["kubernetes", "kube-apiserver"],
        risk: High,
        description: "6443 端口是 Kubernetes API Server 的默认 HTTPS 端口，集群内所有资源操作都经由此入口鉴权。",
        risk_reason: "匿名访问、弱令牌或配置错误可导致集群权限泄露，进而控制所有工作负载与节点。",
        advice: "禁用匿名认证，收紧 RBAC 权限，限制 API 访问来源到管理网段，定期轮换 ServiceAccount 令牌与证书。",
    },
    PortKnowledge {
        port: 7001,
        name: "WebLogic 控制台",
        aliases: &["weblogic", "http-alt", "afs3-callback"],
        risk: High,
        description: "7001 端口是 Oracle WebLogic Server 常用的管理控制台与 HTTP 监听端口，常见于企业中间件。",
        risk_reason: "WebLogic 历史上多次出现反序列化远程代码执行漏洞，默认口令与管理控制台暴露风险极高。",
        advice: "修改默认管理口令，限制控制台访问来源，升级到最新补丁集，下线不必要的控制台或改由堡垒机访问。",
    },
    PortKnowledge {
        port: 8000,
        name: "HTTP 备用服务",
        aliases: &["http-alt", "http"],
        risk: Low,
        description: "8000 端口常用于开发调试服务、API 网关或备用 Web 服务，具体用途需结合服务标识核实。",
        risk_reason: "开发调试接口、框架内置服务器与未完成鉴权的 API 暴露是常见问题，可能泄露源码或调试信息。",
        advice: "确认监听该端口的进程与业务归属，下线非必要调试服务，启用鉴权并限制访问来源。",
    },
    PortKnowledge {
        port: 8080,
        name: "HTTP 代理 / 备用 Web",
        aliases: &["http-proxy", "http-alt", "http"],
        risk: Low,
        description: "8080 端口常用于 Web 应用、反向代理、Tomcat 等中间件的监听端口，也可能运行管理控制台。",
        risk_reason: "管理后台暴露、弱口令、中间件版本漏洞与代理配置不当都可能被利用进行未授权访问。",
        advice: "确认该端口承载的业务与组件版本，下线测试页面与控制台，配置鉴权与访问来源限制，及时升级中间件。",
    },
    PortKnowledge {
        port: 8443,
        name: "HTTPS 备用服务",
        aliases: &["https-alt", "ssl/http"],
        risk: Low,
        description: "8443 端口常用于 Web 管理控制台、API 网关或备用 HTTPS 服务。",
        risk_reason: "管理入口暴露、证书配置错误或组件漏洞仍是主要风险来源。",
        advice: "核查证书与协议版本，限制管理入口来源，确认组件补丁与鉴权配置。",
    },
    PortKnowledge {
        port: 9200,
        name: "Elasticsearch HTTP 接口",
        aliases: &["elasticsearch", "wap-wsp"],
        risk: High,
        description: "9200 端口是 Elasticsearch 的 HTTP REST 接口，用于索引查询、集群管理与数据写入。",
        risk_reason: "未授权访问可读取甚至删除全部索引数据，旧版本还可能通过脚本或快照功能实现远程命令执行。",
        advice: "开启 X-Pack 安全认证或部署反向代理鉴权，限制 9200 仅内网可访问，升级到受支持版本并关闭危险脚本功能。",
    },
    PortKnowledge {
        port: 10250,
        name: "Kubelet API",
        aliases: &["kubelet"],
        risk: High,
        description: "10250 端口是 Kubernetes 节点 Kubelet 的 HTTPS API，用于容器生命周期管理与执行命令。",
        risk_reason: "匿名认证或过度授权可导致攻击者在节点上创建特权容器并挂载宿主文件系统，进而接管节点。",
        advice: "关闭 Kubelet 匿名认证（--anonymous-auth=false），启用 Webhook 授权，限制 API 访问来源到控制面网段。",
    },
    PortKnowledge {
        port: 11211,
        name: "Memcached 缓存",
        aliases: &["memcache", "memcached"],
        risk: High,
        description: "11211 端口为 Memcached 分布式内存缓存服务，默认无认证且支持 UDP。",
        risk_reason: "未授权访问可读取或污染缓存数据，UDP 服务还可被伪造源地址用于流量放大攻击。",
        advice: "仅监听内网或本机并配置访问控制，禁用 UDP 或限制来源，启用 SASL 认证，避免缓存敏感明文数据。",
    },
    PortKnowledge {
        port: 15672,
        name: "RabbitMQ 管理控制台",
        aliases: &["rabbitmq", "http"],
        risk: Medium,
        description: "15672 端口为 RabbitMQ 的 Web 管理控制台，用于查看队列、交换机与用户管理。",
        risk_reason: "默认账号 guest 仅限本机，但配置不当或弱口令会暴露消息中间件管理权限。",
        advice: "修改并删除默认账号，启用强口令与权限隔离，限制管理控制台访问来源，按需关闭管理插件。",
    },
    PortKnowledge {
        port: 27017,
        name: "MongoDB 数据库",
        aliases: &["mongod", "mongodb"],
        risk: High,
        description: "27017 端口为 MongoDB 数据库默认监听端口，承载文档数据库的客户端连接。",
        risk_reason: "旧版本默认不启用认证，未授权访问可导致全部数据库被读取、篡改甚至勒索删除。",
        advice: "启用基于角色的认证并设置强口令，限制绑定地址与来源网段，升级到受支持版本并开启访问审计。",
    },
];

pub fn lookup(port: u16, service: &str) -> Option<&'static PortKnowledge> {
    if let Some(k) = TABLE.iter().find(|k| k.port == port) {
        return Some(k);
    }
    lookup_by_name(service)
}

pub fn lookup_by_name(service: &str) -> Option<&'static PortKnowledge> {
    let s = service.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    TABLE.iter().find(|k| {
        k.aliases
            .iter()
            .any(|a| s == *a || s.starts_with(&format!("{a}/")) || s.ends_with(&format!("/{a}")))
    })
}

pub struct Classification {
    pub service_name: String,
    pub description: String,
    pub risk: RiskLevel,
    pub risk_reason: String,
    pub advice: String,
}

fn combined_service(service: &str, fscan: Option<&FscanServiceInfo>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !service.trim().is_empty() {
        parts.push(service.trim());
    }
    if let Some(f) = fscan {
        for v in [&f.service, &f.plugin, &f.product] {
            if !v.trim().is_empty() {
                parts.push(v.trim());
            }
        }
    }
    parts.join(" ").to_ascii_lowercase()
}

fn heuristic_risk(text: &str) -> (RiskLevel, &'static str) {
    let high_tokens = [
        "telnet", "ftp", "vnc", "redis", "mongodb", "elastic", "memcache", "rsync",
        "docker", "mssql", "mysql", "oracle", "postgres", "rdp", "smb", "netbios",
    ];
    let medium_tokens = [
        "ssh", "msrpc", "rpcbind", "snmp", "ldap", "winrm", "wsman", "netbios",
        "socks", "zookeeper", "rabbitmq", "etcd",
    ];
    if high_tokens.iter().any(|t| text.contains(t)) {
        return (
            High,
            "服务名称命中高危服务特征，该类服务常被用于弱口令爆破、未授权访问或横向移动。",
        );
    }
    if medium_tokens.iter().any(|t| text.contains(t)) {
        return (
            Medium,
            "服务名称命中管理类或可被枚举的服务特征，暴露在可访问网段会扩大攻击面。",
        );
    }
    (
        Low,
        "当前仅能确认端口开放，服务指纹不完整，需结合业务用途判断是否存在真实风险。",
    )
}

/// 结合端口号与已识别的服务信息给出中文说明与风险等级。
pub fn classify(port: u16, service: &str, fscan: Option<&FscanServiceInfo>) -> Classification {
    let fscan_service = fscan.map(|f| f.service.as_str()).unwrap_or("");
    let knowledge = lookup(port, service).or_else(|| lookup(port, fscan_service));

    if let Some(k) = knowledge {
        return Classification {
            service_name: k.name.to_string(),
            description: k.description.to_string(),
            risk: k.risk,
            risk_reason: k.risk_reason.to_string(),
            advice: k.advice.to_string(),
        };
    }

    let combined = combined_service(service, fscan);
    let (risk, reason) = heuristic_risk(&combined);
    let raw = if !service.trim().is_empty() {
        service.trim()
    } else if !fscan_service.trim().is_empty() {
        fscan_service.trim()
    } else {
        ""
    };
    let service_name = if raw.is_empty() {
        "未知服务".to_string()
    } else {
        format!("未收录服务（{raw}）")
    };
    let description = "该端口未命中内置常见服务知识库，当前探测也没有给出明确的服务指纹；需要结合 Nmap 版本识别结果、fscan 插件输出与业务资产台账核实其实际用途。".to_string();
    let advice = "核对该端口对应的进程与业务归属，若不是业务必需则关闭或限制访问来源；若为业务必需，应确认其鉴权配置、版本补丁与访问控制策略。".to_string();

    Classification {
        service_name,
        description,
        risk,
        risk_reason: reason.to_string(),
        advice,
    }
}

/// 从 fscan 的级别字段或文本中解析风险等级。
pub fn parse_risk_text(text: &str) -> Option<RiskLevel> {
    let t = text.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    if t.contains("critical") || t.contains("严重") || t.contains("危急") {
        return Some(Critical);
    }
    if t.contains("high") || t.contains("高危") || t.contains("高风险") {
        return Some(High);
    }
    if t.contains("medium") || t.contains("middle") || t.contains("中危") || t.contains("中风险") {
        return Some(Medium);
    }
    if t.contains("low") || t.contains("低危") || t.contains("低风险") {
        return Some(Low);
    }
    if t == "info" || t.contains("信息") || t.contains("notice") {
        return Some(Info);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ports_get_specific_description() {
        let c = classify(445, "microsoft-ds", None);
        assert!(c.service_name.contains("SMB"));
        assert_eq!(c.risk, High);
        assert!(!c.description.is_empty());
        assert!(!c.advice.is_empty());
    }

    #[test]
    fn custom_port_uses_service_alias() {
        let c = classify(2222, "ssh", None);
        assert!(c.service_name.contains("SSH"));
        assert_eq!(c.risk, Medium);
    }

    #[test]
    fn unknown_port_is_low_with_generic_explanation() {
        let c = classify(45678, "", None);
        assert_eq!(c.service_name, "未知服务");
        assert_eq!(c.risk, Low);
        assert!(c.description.contains("未命中内置常见服务知识库"));
    }

    #[test]
    fn risk_text_parses_common_tokens() {
        assert_eq!(parse_risk_text("High"), Some(High));
        assert_eq!(parse_risk_text("中危"), Some(Medium));
        assert_eq!(parse_risk_text("info"), Some(Info));
        assert_eq!(parse_risk_text("unknown-level"), None);
    }
}

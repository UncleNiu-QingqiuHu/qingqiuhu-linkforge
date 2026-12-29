import type { ReactNode } from "react";

/**
 * 侧栏图标注册表。
 *
 * 后端 `ModuleInfo.icon` 返回语义名，这里按名渲染。
 * 取不到时回退默认图标 —— 新增模块即便忘了登记图标，
 * 导航也不会出现空白位，只是样式朴素一档。
 */
const PATHS: Record<string, ReactNode> = {
  // 网络诊断：信号波动
  wave: <path d="M3 12h3.5L10 4.5 14 19.5 17.5 12H21" />,

  // 子网计算：一个父节点分叉到两个子节点
  split: (
    <>
      <rect x="9" y="2.5" width="6" height="5" rx="1.5" />
      <rect x="2.5" y="16.5" width="6" height="5" rx="1.5" />
      <rect x="15.5" y="16.5" width="6" height="5" rx="1.5" />
      <path d="M12 7.5v4.5M5.5 16.5V12h13v4.5" />
    </>
  ),

  // IP 扫描：雷达扫描
  radar: (
    <>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="4.5" />
      <path d="M12 12l6.4-6.4" />
      <circle cx="12" cy="12" r="1" fill="currentColor" stroke="none" />
    </>
  ),

  // MAC 扫描：芯片
  chip: (
    <>
      <rect x="6.5" y="6.5" width="11" height="11" rx="2" />
      <path d="M10 3v3.5M14 3v3.5M10 17.5V21M14 17.5V21M3 10h3.5M3 14h3.5M17.5 10H21M17.5 14H21" />
    </>
  ),

  // 端口扫描：NIC 端口排针
  ports: (
    <>
      <rect x="3" y="6" width="18" height="12" rx="2" />
      <path d="M7 10v4M10.5 10v4M13.5 10v4M17 10v4" />
    </>
  ),

  // 路径追踪：两点之间的折线路径
  route: (
    <>
      <circle cx="5" cy="19" r="2.4" />
      <circle cx="19" cy="5" r="2.4" />
      <path d="M7.4 19h4.6a3.5 3.5 0 0 0 0-7h-1a3.5 3.5 0 0 1 0-7h5.6" />
    </>
  ),

  // 证书签发：钥匙
  key: (
    <>
      <circle cx="8" cy="15.5" r="4" />
      <path d="M11 12.5L19.5 4M17 6.5l2.5 2.5M14.5 9l2 2" />
    </>
  ),

  // ACME 证书：云形轮廓（DNS-01 依赖云端 DNS）
  cloud: (
    <path d="M7.2 18.5h9.6a3.6 3.6 0 0 0 .5-7.16 5 5 0 0 0-9.55-1.6A4.2 4.2 0 0 0 7.2 18.5z" />
  ),

  // 数字签名：手写签名笔迹 + 下划线
  signature: (
    <>
      <path d="M3.2 15.6c1.9.4 3.1-.9 4.1-2.7 1-1.9 1.9-4.6 3.5-4.6 1.7 0 1.1 3.4 2.6 3.4 1 0 1.5-1.4 2.4-1.4 1 0 1 1.7 2 1.7.6 0 1.1-.4 1.5-1" />
      <path d="M4.5 19.5h15" />
    </>
  ),

  // SSL 证书：盾牌 + 勾
  shield: (
    <>
      <path d="M12 2.5l7.5 3v6c0 4.6-3.1 8.2-7.5 10-4.4-1.8-7.5-5.4-7.5-10v-6z" />
      <path d="M8.8 11.8l2.3 2.3 4.1-4.4" />
    </>
  ),

  // 关于：信息
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5.5" />
      <circle cx="12" cy="7.9" r="1" fill="currentColor" stroke="none" />
    </>
  ),

  // DNS 诊断：层叠的记录条
  dns: (
    <>
      <rect x="3.5" y="4.5" width="17" height="4" rx="1.4" />
      <rect x="3.5" y="10" width="17" height="4" rx="1.4" />
      <rect x="3.5" y="15.5" width="11" height="4" rx="1.4" />
    </>
  ),

  // Web 暴露面：地球经纬线
  web: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c2.6 2.6 3.9 5.6 3.9 9s-1.3 6.4-3.9 9c-2.6-2.6-3.9-5.6-3.9-9S9.4 5.6 12 3z" />
    </>
  ),

  // 基线核查：带勾的清单
  checklist: (
    <>
      <path d="M9 5.5h10.5M9 12h10.5M9 18.5h10.5" />
      <path d="M3.5 5.5l1.5 1.5 2.5-2.6M3.5 12l1.5 1.5 2.5-2.6M3.5 18.5l1.5 1.5 2.5-2.6" />
    </>
  ),

  // 本机连接：两段相扣的链条
  conn: (
    <>
      <path d="M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1.5 1.5" />
      <path d="M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1.5-1.5" />
    </>
  ),

  // 许可：文档
  doc: (
    <>
      <path d="M14 2.5H7a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7.5z" />
      <path d="M14 2.5v5h5" />
      <path d="M8.5 13h7M8.5 17h4.5" />
    </>
  ),
};

/** 未登记图标名的回退：小圆点。 */
const FALLBACK = <circle cx="12" cy="12" r="3.5" />;

interface Props {
  name: string;
  size?: number;
}

export default function NavIcon({ name, size = 17 }: Props) {
  return (
    <svg
      className="nav-icon"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {PATHS[name] ?? FALLBACK}
    </svg>
  );
}

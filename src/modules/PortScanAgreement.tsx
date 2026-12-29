import { useCallback, useEffect, useRef, useState } from "react";
import { t, tf } from "../lib/i18n";
import {
  PORTSCAN_AGREEMENT_EFFECTIVE,
  PORTSCAN_AGREEMENT_INTRO,
  PORTSCAN_AGREEMENT_SECTIONS,
  PORTSCAN_AGREEMENT_TITLE,
  PORTSCAN_AGREEMENT_VERSION,
} from "../lib/portscanAgreement";
import type { PortScanAgreementStatus } from "../lib/types";

/**
 * 授权协议弹窗。
 *
 * - `reviewOnly = false`：阻塞模式，未同意当前版本协议时弹出，必须滚动阅读至底部并勾选后才能同意；
 *   点击「不同意」仅关闭弹窗并返回页面，页面保持锁定直到同意协议。
 * - `reviewOnly = true`：已同意后的查看模式，仅展示协议正文与同意留痕。
 */
export function AgreementModal({
  status,
  reviewOnly,
  busy,
  error,
  onAccept,
  onDecline,
}: {
  status: PortScanAgreementStatus;
  reviewOnly: boolean;
  busy: boolean;
  error: string;
  onAccept: () => void;
  onDecline: () => void;
}) {
  const [scrolledEnd, setScrolledEnd] = useState(false);
  const [checked, setChecked] = useState(false);
  const bodyRef = useRef<HTMLDivElement | null>(null);

  const checkScroll = useCallback(() => {
    const el = bodyRef.current;
    if (!el) return;
    // 内容不足一屏或已滚动到接近底部即视为已阅读完毕
    if (el.scrollHeight <= el.clientHeight + 8 || el.scrollTop + el.clientHeight >= el.scrollHeight - 16) {
      setScrolledEnd(true);
    }
  }, []);

  useEffect(() => {
    // 弹窗渲染后与窗口尺寸变化时重新判断是否已读到底部
    const raf = requestAnimationFrame(checkScroll);
    window.addEventListener("resize", checkScroll);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", checkScroll);
    };
  }, [checkScroll]);

  const canAgree = scrolledEnd && checked && !busy;

  return (
    <div className="ps-modal-mask" role="presentation">
      <div
        className="ps-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ps-agreement-title"
      >
        <div className="ps-modal-head">
          <div className="ps-modal-title-wrap">
            <span className="ps-modal-icon" aria-hidden="true">
              §
            </span>
            <div style={{ minWidth: 0 }}>
              <div className="ps-modal-title" id="ps-agreement-title">
                {t(PORTSCAN_AGREEMENT_TITLE)}
                <span className="mono ps-modal-ver">v{PORTSCAN_AGREEMENT_VERSION}</span>
              </div>
              <div className="ps-modal-sub">
                {reviewOnly
                  ? tf("协议版本 v{0} · 生效日期 {1}", PORTSCAN_AGREEMENT_VERSION, PORTSCAN_AGREEMENT_EFFECTIVE)
                  : t("执行端口扫描前，请完整阅读并同意以下授权协议")}
              </div>
            </div>
          </div>
          {!reviewOnly && (
            <span className="tag warn">{t("必须同意后方可扫描")}</span>
          )}
        </div>

        {reviewOnly && status.accepted && (
          <div className="ps-modal-accepted">
            <span className="tag ok">{tf("已同意 v{0}", status.acceptedVersion)}</span>
            <span>
              {tf("同意时间 {0}", status.acceptedAt || "—")}
              {status.hostname ? ` · ${status.hostname}` : ""}
              {status.username ? ` · ${status.username}` : ""}
            </span>
          </div>
        )}

        <div
          className="ps-modal-body"
          ref={bodyRef}
          onScroll={checkScroll}
          tabIndex={0}
          aria-label={t("授权协议正文")}
        >
          <p className="ps-agreement-p">{t(PORTSCAN_AGREEMENT_INTRO)}</p>
          {PORTSCAN_AGREEMENT_SECTIONS.map((sec) => (
            <section key={sec.heading} className="ps-agreement-sec">
              <h4>{t(sec.heading)}</h4>
              {sec.paragraphs.map((p, i) => (
                <p key={i} className="ps-agreement-p">
                  {t(p)}
                </p>
              ))}
            </section>
          ))}
          <div className="ps-agreement-end">{t("—— 协议正文结束 ——")}</div>
        </div>

        {error && (
          <div className="alert error" style={{ margin: "0 18px 4px" }}>
            {error}
          </div>
        )}

        {reviewOnly ? (
          <div className="ps-modal-foot">
            <span className="ps-modal-hint" />
            <div className="ps-modal-actions">
              <button className="btn primary" type="button" onClick={onDecline}>
                {t("关闭")}
              </button>
            </div>
          </div>
        ) : (
          <>
            <div className="ps-modal-foot">
              <label className={`check ps-agree-check${scrolledEnd ? "" : " disabled"}`}>
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={!scrolledEnd || busy}
                  onChange={(e) => setChecked(e.target.checked)}
                />
                <span>
                  {scrolledEnd
                    ? tf("我已阅读并同意《端口扫描用户授权协议》v{0} 全部条款", PORTSCAN_AGREEMENT_VERSION)
                    : t("请先滚动阅读至协议底部，再勾选同意")}
                </span>
              </label>
              <div className="ps-modal-actions">
                <button className="btn" type="button" onClick={onDecline} disabled={busy}>
                  {t("不同意")}
                </button>
                <button
                  className="btn primary"
                  type="button"
                  onClick={onAccept}
                  disabled={!canAgree}
                >
                  {busy ? t("保存中…") : t("同意并继续")}
                </button>
              </div>
            </div>
            <div className="ps-modal-tip">
              {t("点击「不同意」将返回扫描页面并锁定扫描功能，直到您阅读并同意本协议；同意记录（版本、时间、主机与用户名）会随扫描报告留存。")}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

import ModuleTabs from "../components/ModuleTabs";
import SslCert from "./SslCert";
import PkiCerts from "./PkiCerts";
import AcmeCert from "./AcmeCert";

/** 证书管理合并页：证书链检查、私有 CA 签发与 ACME 证书统一入口。 */
export default function CertCenter() {
  return (
    <ModuleTabs
      tabs={[
        { id: "sslCert", label: "SSL 证书", render: () => <SslCert /> },
        { id: "pki", label: "证书签发", render: () => <PkiCerts /> },
        { id: "acme", label: "ACME 证书", render: () => <AcmeCert /> },
      ]}
    />
  );
}

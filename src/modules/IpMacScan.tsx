import ModuleTabs from "../components/ModuleTabs";
import IpScan from "./IpScan";
import MacScan from "./MacScan";

/** IP 扫描与 MAC 扫描合并页：一个看三层可达性，一个看二层邻居与厂商归属。 */
export default function IpMacScan() {
  return (
    <ModuleTabs
      tabs={[
        { id: "ipScan", label: "IP 扫描", render: () => <IpScan /> },
        { id: "macScan", label: "MAC 扫描", render: () => <MacScan /> },
      ]}
    />
  );
}

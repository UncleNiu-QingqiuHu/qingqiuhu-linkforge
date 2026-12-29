import ModuleTabs from "../components/ModuleTabs";
import RouteTrace from "./RouteTrace";
import DnsTool from "./DnsTool";

/** 路径追踪与 DNS 诊断合并页：同属连通性排查链路，路径定位「断在哪一跳」、DNS 定位「解析对不对」。 */
export default function PathDns() {
  return (
    <ModuleTabs
      tabs={[
        { id: "trace", label: "路径追踪", render: () => <RouteTrace /> },
        { id: "dns", label: "DNS 诊断", render: () => <DnsTool /> },
      ]}
    />
  );
}

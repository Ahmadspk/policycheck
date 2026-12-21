import { createClient } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
const CONTRACT = "0xEA997aEB5f0c1301803F30fd5850790bE6ADb298";
const client = createClient({ chain: studionet });
const show = (l, v) => console.log(l, JSON.stringify(v, (_, x) => typeof x === "bigint" ? x.toString() : x, 2));
show("get_stats", await client.readContract({ address: CONTRACT, functionName: "get_stats", args: [] }));
show("get_current_policy", await client.readContract({ address: CONTRACT, functionName: "get_current_policy", args: [] }));
show("get_audit audit_1", await client.readContract({ address: CONTRACT, functionName: "get_audit", args: ["audit_1"] }));
show("get_audit audit_2", await client.readContract({ address: CONTRACT, functionName: "get_audit", args: ["audit_2"] }));

export function gatewayEnv(env) {
 const send=async body=>{
  if(!env.TC_D1_GATEWAY_TOKEN)throw new Error("TCSer gateway secret missing");
  const response=await fetch("https://data.theegget.com/database/query",{method:"POST",redirect:"error",headers:{"Content-Type":"application/json","Authorization":"Bearer "+env.TC_D1_GATEWAY_TOKEN,"X-TC-Service":"TCChat"},body:JSON.stringify(body),signal:AbortSignal.timeout(30000)});
  const data=await response.json();
  if(!response.ok||data.success===false||!Array.isArray(data.result)||data.result.some(r=>r.success===false))throw new Error("TCSer database request failed");
  return data.result;
 };
 const prepare=(sql,params=[])=>{
  const query={sql,params};
  const all=async()=>(await send(query))[0];
  return {query,bind:(...values)=>prepare(sql,values),all,run:all,first:async column=>{const row=(await all()).results?.[0];return row==null?null:column===undefined?row:row[column]??null;},raw:async(options={})=>{const rows=(await all()).results||[];return options.columnNames&&rows.length?[Object.keys(rows[0]),...rows.map(Object.values)]:rows.map(Object.values);}};
 };
 if(env.APP_ENV==="preview")throw new Error("TCSer preview database routing not configured");
 return {...env,TC:{prepare,batch:statements=>send({batch:statements.map(s=>s.query)})}};
}

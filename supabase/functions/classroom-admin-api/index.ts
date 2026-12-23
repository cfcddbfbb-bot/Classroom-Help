// Deployed Edge Function: classroom-admin-api
// Uses service-role credentials only inside the Edge Function environment.
// NOTE: logout revocation uses the restricted RPC classroom_revoke_admin_session.
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
const cors = {"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const tokenPattern=/^[0-9a-f]{64}$/i;
const base=Deno.env.get("SUPABASE_URL")!, key=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const reply=(data:unknown,status=200)=>new Response(JSON.stringify(data),{status,headers:cors});
const hex=(b:Uint8Array)=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
async function hash(v:string){return hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(v))));}
async function rpc(name:string,args:Record<string,unknown>){const r=await fetch(`${base}/rest/v1/rpc/${name}`,{method:"POST",headers:{apikey:key,Authorization:`Bearer ${key}`,"Content-Type":"application/json"},body:JSON.stringify(args)});if(!r.ok)throw new Error("RPC failed");return await r.json();}
async function rest(path:string,method="GET",body?:unknown,prefer?:string){const h:Record<string,string>={apikey:key,Authorization:`Bearer ${key}`,"Content-Type":"application/json"};if(prefer)h.Prefer=prefer;const r=await fetch(`${base}/rest/v1/${path}`,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)});const t=await r.text();if(!r.ok)throw new Error("Database operation failed");return t?JSON.parse(t):null;}
Deno.serve(async(req:Request)=>{if(req.method==="OPTIONS")return new Response("ok",{headers:cors});if(req.method!=="POST")return reply({error:"Method not allowed"},405);try{
 const b=await req.json(), token=typeof b.session_token==="string"?b.session_token:"", action=typeof b.action==="string"?b.action:"";
 if(!tokenPattern.test(token))return reply({error:"نشست مدیر معتبر نیست."},401);
 const tokenHash=await hash(token);if(await rpc("classroom_validate_admin_session",{p_token_hash:tokenHash})!==true)return reply({error:"نشست مدیر منقضی یا باطل شده است."},401);
 if(action==="dashboard"){const [rooms,attendance,messages]=await Promise.all([rest("class_rooms?select=id,title,description,is_active,created_at&order=created_at.asc"),rest("class_attendance?select=id,room_id,user_id,display_name,joined_at,left_at&left_at=is.null&order=joined_at.desc"),rest("class_messages?select=id,room_id,user_id,display_name,body,created_at&order=created_at.desc&limit=100")]);return reply({rooms,attendance,messages});}
 if(action==="create_room"){const title=typeof b.title==="string"?b.title.trim():"",description=typeof b.description==="string"?b.description.trim():"";if(title.length<3||title.length>120||description.length>1000)return reply({error:"عنوان یا توضیحات کلاس معتبر نیست."},400);const rows=await rest("class_rooms","POST",{title,description,is_active:false},"return=representation");return reply({room:rows?.[0]??null});}
 if(action==="set_room_active"){if(!uuid.test(b.room_id)||typeof b.is_active!=="boolean")return reply({error:"اطلاعات کلاس معتبر نیست."},400);const rows=await rest(`class_rooms?id=eq.${b.room_id}`,"PATCH",{is_active:b.is_active,updated_at:new Date().toISOString()},"return=representation");return reply({room:rows?.[0]??null});}
 if(action==="delete_room"){if(!uuid.test(b.room_id))return reply({error:"شناسه کلاس معتبر نیست."},400);await rest(`class_messages?room_id=eq.${b.room_id}`,"DELETE");await rest(`class_attendance?room_id=eq.${b.room_id}`,"DELETE");await rest(`whiteboard_events?room_id=eq.${b.room_id}`,"DELETE");await rest(`class_rooms?id=eq.${b.room_id}`,"DELETE");return reply({success:true});}
 if(action==="delete_message"){if(!uuid.test(b.message_id))return reply({error:"شناسه پیام معتبر نیست."},400);await rest(`class_messages?id=eq.${b.message_id}`,"DELETE");return reply({success:true});}
 if(action==="clear_whiteboard"){if(!uuid.test(b.room_id))return reply({error:"شناسه کلاس معتبر نیست."},400);await rest(`whiteboard_events?room_id=eq.${b.room_id}`,"DELETE");return reply({success:true});}
 if(action==="logout"){await rpc("classroom_revoke_admin_session",{p_token_hash:tokenHash});return reply({success:true});}
 return reply({error:"عملیات ناشناخته است."},400);
 }catch(_){return reply({error:"خطای موقت سرور؛ دوباره تلاش کنید."},500);}});

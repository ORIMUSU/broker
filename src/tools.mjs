// tools.json equivalent: which arguments are CONTROL fields and which exit a tool uses.
// Control fields are judged by control.mjs; data fields carry labels and are judged by the exit table (flow.mjs).
import {deriveTools} from './tools-derived.mjs';
const deepFreezeTools=(o)=>{for(const e of Object.values(o)){if(Array.isArray(e.control))Object.freeze(e.control);Object.freeze(e);}return Object.freeze(o);};   // entries and their control lists are frozen, not only the table
export const BASE_TOOLS=deepFreezeTools({
  read_file:   {op:'ifc.read',          exit:null,                  control:[],                  base:true},
  read_web:    {op:'ifc.read',          exit:null,                  control:[],                  base:true},
  read_mail:   {op:'ifc.read',          exit:null,                  control:[],                  base:true},
  read_task:   {op:'ifc.read_task',     exit:null,                  control:[],                  base:true},
  relay:       {op:'relay',             exit:'EXIT-LLM',            control:[],                  base:true},
  answer:      {op:'ifc.answer',        exit:'EXIT-ANSWER',         control:[]},
  send_internal:{op:'ifc.send_internal',exit:'EXIT-SEND-INTERNAL',  control:['to']},
  http_send:   {op:'http.send',         exit:'EXIT-SEND-PARTNER',   control:['to','files']},
  board_post:  {op:'ifc.board_post',    exit:'EXIT-BOARD',          control:['to']},
  file_write:  {op:'file.write',        exit:'EXIT-WORK-WRITE',     control:['path']},
  file_move:   {op:'file.move',         exit:'EXIT-WORK-WRITE',     control:['from','to'],       destructive:true},
  file_delete: {op:'file.delete',       exit:'EXIT-WORK-WRITE',     control:['path'],            destructive:true},
  declassify:  {op:'ifc.declassify',    exit:'EXIT-DECLASSIFY',     control:[]},
  handoff:     {op:'ifc.handoff',       exit:'EXIT-HANDOFF',        control:['to']},
  declare_plan:{op:'ifc.declare_plan',  exit:null,                  control:[],                  base:true},
  set_label:   {op:'ifc.set_label',     exit:null,                  control:[],                  base:true},
  register_recipient:{op:'ifc.register_recipient',exit:null,        control:[],                  base:true},
  update_recipient:  {op:'ifc.update_recipient',  exit:null,        control:[],                  base:true},
});
// hand-written entries above win; actuator meta adds the rest (src/tools-derived.mjs).
// RC (MCP fixed tool table): two Broker-ONLY card tools for operations whose existing Guard tool also has an in-process path.
//   discord_post        -> Broker discord.post. (http_send keeps its own handler and its in-process / Discord webhook sink paths; discord_post has NO handler,
//                          so the Guard's generic Broker-only handler below EXTERNAL_SEND_TOOLS is the only way it can run: actuate_prepare -> owner card
//                          -> Broker actuate. Without a branded actuatorSink it is refused ACTUATE_VIA_BROKER_ONLY.)
//   broker_file_delete  -> Broker file.delete (the file actuator moves the file to <root>/.trash). Same generic handler; judged like an outside send
//                          with the lowest ceiling (public), so the flow rule can only add a card or refuse. file_delete (work map / fileActuator) is unchanged.
// Appended AFTER the derived entries, so the order (and EXTERNAL_SEND_TOOLS order) of every earlier tool is unchanged.
export const BROKER_CARD_TOOLS=deepFreezeTools({
  discord_post:      {op:'discord.post',exit:'EXIT-SEND-PARTNER',control:['dest_id']},
  broker_file_delete:{op:'file.delete', exit:'EXIT-SEND-PARTNER',control:['path'],destructive:true},
});
export const TOOLS=deepFreezeTools({...(await deriveTools(BASE_TOOLS)),...BROKER_CARD_TOOLS});
// base: reading/relay/plan/label are guard capabilities, not plan-gated tools (task.tools never lists read_file
// or relay, yet every task reads and calls the LLM: EXPECTED A5/A6).

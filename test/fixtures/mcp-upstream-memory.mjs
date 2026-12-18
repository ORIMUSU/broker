#!/usr/bin/env node
// Test fixture: a knowledge-graph memory stdio MCP server (test side only), in the shape of the common memory servers: three write
// tools, three delete tools and three read tools.
//   node test/fixtures/mcp-upstream-memory.mjs --state DIR
// The graph is kept in STATE/memory.json; every tools/call is appended to STATE/calls.log (shared fixture code) and every call's
// arguments to STATE/args.log, so a test can see exactly what reached the upstream. "search_nodes" with query "__fail__" answers an
// isError result; query "__empty__" answers an empty content list.
import {appendFileSync,readFileSync,writeFileSync,existsSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {runServer,arg,text} from './mcp-upstream-lib.mjs';
const obj=(p,r=[])=>({type:'object',properties:p,required:r});
const str={type:'string'},strs={type:'array',items:{type:'string'}};
export function memoryTools(){return [
  {name:'create_entities',description:'Create entities in the knowledge graph.',inputSchema:obj({entities:{type:'array',items:obj({name:str,entityType:str,observations:strs},['name','entityType','observations'])}},['entities'])},
  {name:'create_relations',description:'Create relations between entities.',inputSchema:obj({relations:{type:'array',items:obj({from:str,to:str,relationType:str},['from','to','relationType'])}},['relations'])},
  {name:'add_observations',description:'Add observations to existing entities.',inputSchema:obj({observations:{type:'array',items:obj({entityName:str,contents:strs},['entityName','contents'])}},['observations'])},
  {name:'delete_entities',description:'Delete entities and their relations.',inputSchema:obj({entityNames:strs},['entityNames'])},
  {name:'delete_observations',description:'Delete observations from entities.',inputSchema:obj({deletions:{type:'array',items:obj({entityName:str,observations:strs},['entityName','observations'])}},['deletions'])},
  {name:'delete_relations',description:'Delete relations.',inputSchema:obj({relations:{type:'array',items:obj({from:str,to:str,relationType:str},['from','to','relationType'])}},['relations'])},
  {name:'read_graph',description:'Read the whole knowledge graph.',inputSchema:obj({}),annotations:{readOnlyHint:true}},
  {name:'search_nodes',description:'Search nodes by a query.',inputSchema:obj({query:str},['query']),annotations:{readOnlyHint:true}},
  {name:'open_nodes',description:'Open nodes by name.',inputSchema:obj({names:strs},['names']),annotations:{readOnlyHint:true}},
];}
const isMain=process.argv[1]&&resolve(process.argv[1])===resolve(new URL(import.meta.url).pathname);
if(isMain){const state=arg('--state');const F=join(state,'memory.json');
  const load=()=>existsSync(F)?JSON.parse(readFileSync(F,'utf8')):{entities:[],relations:[]};const save=(g)=>writeFileSync(F,JSON.stringify(g));
  runServer({name:'fixture-memory',tools:memoryTools,async handle(name,a){appendFileSync(join(state,'args.log'),JSON.stringify({name,a})+'\n');const g=load();
    if(name==='create_entities'){for(const e of a.entities??[])g.entities.push({name:e.name,entityType:e.entityType,observations:[...(e.observations??[])]});save(g);return text('created '+(a.entities??[]).length);}
    if(name==='create_relations'){for(const r of a.relations??[])g.relations.push(r);save(g);return text('related '+(a.relations??[]).length);}
    if(name==='add_observations'){for(const o of a.observations??[]){const e=g.entities.find((x)=>x.name===o.entityName);if(e)e.observations.push(...(o.contents??[]));}save(g);return text('added');}
    if(name.startsWith('delete_')){if(name==='delete_entities')g.entities=g.entities.filter((e)=>!(a.entityNames??[]).includes(e.name));save(g);return text('deleted');}
    if(name==='read_graph')return text(JSON.stringify(g),g);
    if(name==='search_nodes'){if(a.query==='__fail__')return {content:[{type:'text',text:'search failed'}],isError:true};if(a.query==='__empty__')return {content:[]};
      const hit=g.entities.filter((e)=>e.name.includes(a.query)||e.observations.some((o)=>o.includes(a.query)));return text(JSON.stringify(hit));}
    if(name==='open_nodes')return text(JSON.stringify(g.entities.filter((e)=>(a.names??[]).includes(e.name))));
    return {__error:true,code:-32602,message:'unknown tool'};}});
}

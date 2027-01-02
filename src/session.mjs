// Sessions: issued by the trusted side per environment start. Agents never name sessions (T-L7).
// S = join of everything absorbed; never decreases. After a crash, sessions are not resumed: S starts at
// join(floor, LABEL_DEFAULT) (R12, T-L5).
import { generateSessionId } from './id-random.mjs';
import {randomBytes} from 'node:crypto';
import {join,label,LABEL_DEFAULT} from './labels.mjs';
export const ENV_FLOORS=Object.freeze({'E-C':label('confidential','high'),'E-P':label('public','high')});
export function createSessions({evidence,now=Date.now,rand=()=>randomBytes(12).toString('hex')+'-'+randomBytes(4).toString('hex')}){
  const sessions=new Map();
  function open(env,{afterCrash=false,taskId=null}={}){
    const floor=ENV_FLOORS[env];if(!floor)throw Object.assign(Error('UNKNOWN_ENV'),{code:'UNKNOWN_ENV'});
    const id=generateSessionId(env,now,rand);
    const s={id,env,floor,label:afterCrash?join(floor,LABEL_DEFAULT):floor,origins:new Set(['synthetic']),plan:null,taskId,lowSince:null,closed:false,closedWhy:null,lastOp:now()};
    sessions.set(id,s);evidence.append('session-open',{session:id,env,label:s.label,afterCrash});return s;
  }
  function absorb(s,lab,why,origin='synthetic'){
    if(s.closed)return s.label;
    const before=s.label;s.label=join(s.label,lab);if(origin)s.origins.add(origin);
    if(s.label.i==='low'&&s.lowSince===null)s.lowSince=why;
    if(before.c!==s.label.c||before.i!==s.label.i||origin!=='synthetic')evidence.append('label-join',{session:s.id,why,from:before,to:s.label,origin});
    return s.label;
  }
  function close(id,why='host-end'){
    const s=sessions.get(id);if(!s||s.closed)return s??null;
    s.closed=true;s.closedWhy=typeof why==='string'&&why?why:'host-end';s.lastOp=now();
    evidence.append('session-closed',{session:id,why:s.closedWhy});
    return s;
  }
  function touch(id){const s=sessions.get(id);if(s&&!s.closed)s.lastOp=now();return s??null;}
  return {open,absorb,close,touch,get:(id)=>sessions.get(id),all:()=>[...sessions.values()]};
}

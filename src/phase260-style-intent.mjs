/** TCL v0.270.0 — Phase 260: understand style requests written in plain English.
 *
 * "Make it navy blue with rounder corners and bigger text" is a change to the platform's design
 * tokens, not to the code: it is applied in seconds, costs nothing and can be undone. Anything that
 * is not about the overall look ("add a gallery page", "change the heading to …") is passed on to
 * the AI as a normal change request. Requests are split into clauses; each clause is either fully
 * understood as style, or sent on to the AI unchanged.
 */
import {FONT_STYLES} from './phase150-ship-spec.mjs';

export const COLOURS=Object.freeze({
 red:'#d32f2f',crimson:'#b0123b',maroon:'#7b1e2b',burgundy:'#800020',wine:'#722f37',rose:'#e11d48',pink:'#e91e63','hot pink':'#ff1493',magenta:'#c2185b',
 orange:'#f57c00',coral:'#ff6f61',peach:'#f4a261',amber:'#ffb300',yellow:'#fbc02d',gold:'#c9a227',mustard:'#d4a017',
 green:'#2e7d32','dark green':'#1b5e20','forest green':'#228b22','lime':'#7cb342',olive:'#6b8e23',mint:'#3eb489',sage:'#87a96b',emerald:'#10b981',teal:'#00897b',turquoise:'#1abc9c',
 cyan:'#0097a7',aqua:'#00a3a3','sky blue':'#0ea5e9','light blue':'#4fa3e0',blue:'#1e66f5','royal blue':'#2b50e0','dark blue':'#1a3a8a',navy:'#1f2a5a','navy blue':'#1f2a5a',cobalt:'#0047ab',indigo:'#4f46e5',
 purple:'#7b1fa2',violet:'#7c3aed',lavender:'#8e7cc3',lilac:'#a47fd6',plum:'#8e4585',
 brown:'#795548',chocolate:'#5d4037',tan:'#b08d57',beige:'#c8ad7f',black:'#1f1f24',charcoal:'#36454f',grey:'#607d8b',gray:'#607d8b',silver:'#8a99a6',slate:'#475569'
});
const MOOD_WORDS=[
 ['luxury',/\b(elegant|luxur(?:y|ious)|premium|classy|sophisticated|upscale|high[- ]end|posh)\b/],
 ['playful',/\b(playful|fun|friendl(?:y|ier)|cheerful|colou?rful|vibrant|happy|kid[- ]?friendly)\b/],
 ['calm',/\b(calm(?:er|ing)?|soothing|relaxing|peaceful|gentle|soft(?:er)?)\b/],
 ['eco',/\b(natural|earthy|eco|organic|green feel)\b/],
 ['bold',/\b(bold(?:er)?|striking|edgy|techy|futuristic|energetic|dramatic)\b/],
 ['corporate',/\b(professional|corporate|business[- ]like|serious|formal|trustworthy)\b/],
 ['modern',/\b(modern|clean|minimal(?:ist)?|simple|sleek|fresh|contemporary)\b/]
];
// Words that make a clause about content or behaviour rather than the overall look.
const FEATURE=/\b(add|adds|adding|remove|delete|create|include|insert|show|display|list|put|replace|rename|write|reword|page|pages|form|section|field|button|link|logo|image|images|photo|picture|gallery|menu item|login|sign[- ]?in|booking|search|filter|table|chart|map|video|footer text|heading text|title text|text that|says?|price|prices|email|phone|address|feature|function)\b/i;

function splitClauses(text){
 return String(text||'').replace(/\s+/g,' ').split(/(?:[.;!?]+\s*|,\s*(?:and\s+|but\s+|also\s+|then\s+)?|\s+(?:and|also|plus|then|but)\s+(?=(?:make|use|change|switch|give|set|add|remove|put|create|include|show|turn|have|i want|can you|could you|please)\b))/i).map(c=>c.trim()).filter(Boolean);
}
function colourIn(c){
 const hex=c.match(/#([0-9a-f]{6}|[0-9a-f]{3})\b/i);
 if(hex){const h=hex[1].length===3?hex[1].split('').map(x=>x+x).join(''):hex[1];return {hex:'#'+h.toLowerCase(),name:'#'+h.toLowerCase()}}
 const names=Object.keys(COLOURS).sort((a,b)=>b.length-a.length);
 for(const n of names){if(new RegExp('\\b'+n.replace(/ /g,'[ -]')+'\\b','i').test(c))return {hex:COLOURS[n],name:n}}
 return null;
}
/** Parse one clause. Returns null when it is not (only) about the overall look. */
export function parseStyleClause(clause){
 const c=clause.toLowerCase();
 if(FEATURE.test(c))return null;
 const d={},said=[];
 const col=colourIn(c);
 if(col&&(/\b(colou?r|theme|brand|palette|accent|make (?:it|the (?:site|website|app|page|whole thing))|use|in|switch|change|go|more)\b/.test(c)||new RegExp('^\\s*(?:'+col.name.replace(/[#]/g,'\\#')+')(?:\\s+please)?\\s*$').test(c))){d.brand=col.hex;said.push('main colour '+col.name)}
 if(/\b(dark(?:er)? (?:mode|theme|background)|night mode|make it dark|go dark|dark look|black background)\b/.test(c)||/^\s*dark\s*$/.test(c)){d.mode='dark';said.push('dark mode')}
 else if(/\b(light (?:mode|theme|background)|white background|make it light|brighter background|day mode)\b/.test(c)){d.mode='light';said.push('light mode')}
 else if(/\b(automatic|follow (?:my|the) (?:system|computer)|match (?:my|the) (?:system|device))\b/.test(c)&&/\b(mode|theme|dark|light)\b/.test(c)){d.mode='auto';said.push('light or dark to match the device')}
 if(/\b(pill|fully rounded|very rounded|round(?:er)? buttons)\b/.test(c)){d.radius='pill';said.push('pill-shaped buttons')}
 else if(/\b(rounded|round(?:er)?|softer corners|curved)\b/.test(c)&&/\b(corner|corners|edge|edges|button|buttons|card|cards|rounded|rounder)\b/.test(c)){d.radius='rounded';said.push('rounded corners')}
 else if(/\b(sharp|square|squared|straight)\b/.test(c)&&/\b(corner|corners|edge|edges|button|buttons|card|cards|sharp|square)\b/.test(c)){d.radius='sharp';said.push('sharp corners')}
 if(/\b(compact|tighter|denser|less (?:white )?space|smaller gaps)\b/.test(c)){d.density='compact';said.push('compact spacing')}
 else if(/\b(more (?:white )?space|roomier|airier|more breathing room|spacious|less cramped)\b/.test(c)){d.density='comfortable';said.push('roomier spacing')}
 if(/\b(bigger|larger|large|easier to read|readable)\b/.test(c)&&/\b(text|font|fonts|letters|words|writing|type)\b/.test(c)){d.textSize='large';said.push('larger text')}
 else if(/\b(smaller|normal|regular|standard)\b/.test(c)&&/\b(text|font|letters|type)\b/.test(c)){d.textSize='normal';said.push('normal text size')}
 if(/\b(font|fonts|typeface|typography|lettering|writing)\b/.test(c)||/\b(serif)\b/.test(c)){
  const f=/\b(serif|classic|traditional|elegant|old[- ]style|book)\b/.test(c)&&!/\bsans\b/.test(c)?'classic':/\b(friendl(?:y|ier)|rounded|soft(?:er)?|playful|fun)\b/.test(c)?'friendly':/\b(techy|technical|code|mono(?:space)?|typewriter)\b/.test(c)?'technical':/\b(modern|clean|sans|simple|plain)\b/.test(c)?'modern':null;
  if(f){d.font=f;said.push(FONT_STYLES[f].label.toLowerCase()+' font')}
 }
 const fontWords=/\b(font|fonts|typeface|typography|lettering|writing|text)\b/.test(c);
 for(const [mood,re] of MOOD_WORDS){if(re.test(c)&&!(fontWords&&d.font)){d.mood=mood;said.push(mood==='luxury'?'an elegant look':mood==='playful'?'a friendlier, playful look':mood==='corporate'?'a professional look':mood==='eco'?'a natural look':'a '+mood+' look');break}}
 if(!said.length)return null;
 return {design:d,said};
}
/** Split a request into a design-token patch and the rest (for the AI). */
export function parseStyleRequest(text){
 const design={},said=[],rest=[];
 for(const clause of splitClauses(text)){const r=parseStyleClause(clause);if(r){Object.assign(design,r.design);said.push(...r.said)}else rest.push(clause)}
 if(design.textSize==='normal')design.textSize=undefined;
 return {design,said:[...new Set(said)],rest:rest.join('. ').trim(),styleOnly:!rest.length&&said.length>0,hasStyle:said.length>0};
}
/** One-line description of a look, for people. */
export function describeLook(d={}){
 const name=Object.entries(COLOURS).find(([,h])=>h===d.brand)?.[0];
 return [({modern:'Modern',bold:'Bold',corporate:'Professional',calm:'Calm',eco:'Natural',playful:'Playful',luxury:'Elegant'})[d.mood]||'Modern',
  d.brand?(name||d.brand):null,d.mode==='dark'?'dark':d.mode==='light'?'light':null,d.font?FONT_STYLES[d.font]?.label.toLowerCase()+' font':null,
  d.radius==='pill'?'pill buttons':d.radius==='sharp'?'sharp corners':null,d.textSize==='large'?'large text':null,d.density==='compact'?'compact':null].filter(Boolean).join(' · ');
}

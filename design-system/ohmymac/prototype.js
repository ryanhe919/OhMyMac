// Offline design prototype. Sample records only. No disk or permission APIs.
const $ = sel => document.querySelector(sel);
const esc = value => String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const filters = ['全部','应用程序','App Store','Formula','Cask'];
const sources = ['独立安装','系统应用','App Store','Formula','Cask'];
// Names, versions, sizes and sources illustrate layout. MB uses decimal units.
const records = [
 ['Xcode','16.2',2,12800,'com.apple.dt.Xcode','#138bfc'],
 ['Docker','4.39.0',4,2820,'com.docker.docker','#2498ff'],
 ['Google Chrome','134.0.6998.89',0,1150,'com.google.Chrome','#f8ba32'],
 ['Visual Studio Code','1.98.2',0,784,'com.microsoft.VSCode','#009df9'],
 ['Blender','4.4.1',0,636,'org.blenderfoundation.blender','#f4831b'],
 ['Postman','11.36.1',0,490,'com.postmanlabs.mac','#fd6136'],
 ['Notion','4.1.0',4,341,'notion.id','#9198b5'],
 ['Safari','18.3',1,180,'com.apple.Safari','#139aeb'],
 ['iTerm','3.5.5',4,118,'com.googlecode.iterm2','#33ae81'],
 ['Music','1.5.3',1,64,'com.apple.Music','#ff4264'],
 ['Notes','4.11',1,34.4,'com.apple.Notes','#efcc40'],
 ['Shortcuts','7.0',1,28,'com.apple.shortcuts','#9462ec'],
 ['Terminal','2.14',1,11.3,'com.apple.Terminal','#707f92'],
 ['Maps','3.0',1,32,'com.apple.Maps','#a7ca36'],
 ['Freeform','3.3',1,58,'com.apple.freeform','#f17651'],
 ['Preview','11.0',1,46,'com.apple.Preview','#9cace2'],
 ['git','2.48.1',3,57.3],['fd','10.2.0',3,3.1],['ripgrep','14.1.1',3,6.2],
 ['zstd','1.5.7',3,2.5],['just','1.39.0',3,5.9],['ffmpeg','7.1.1',3,81]
].map(([name,version,source,mb,bundle,halo],id)=>({
 id,name,version,source,mb,bundle,halo:halo||'#738197',
 file:name.toLowerCase().replaceAll(' ','-'),
 path:source===3?'/opt/homebrew/Cellar/'+name+'/'+version:(source===1?'/System/Applications/'+(name==='Terminal'?'Utilities/':''):'/Applications/')+name+'.app',
 arch:source===3||[1,5,8].includes(id)?'Apple Silicon':'Universal'
}));
const longApp={...records[3],id:records.length,name:'Visual Studio Code — Insiders',bundle:'com.microsoft.VSCodeInsiders',path:'/Applications/Visual Studio Code - Insiders.app'};
const paths=['/Applications/Example.app','/System/Applications/Safari.app','/Users/example/Library/Application Support/Example Suite/Cache Data 2026',''];
const sections=['软件总览','安全卸载','内核诊断'];
const scenes={
 overview:'软件总览', compact:'小窗口详情', empty:'首次扫描', miss:'搜索无结果', scanning:'刷新中', error:'扫描失败',
 safety:'安全卸载', granted:'已授权', guide:'图文说明', coach:'分步引导', done:'授权完成',
 diagnostics:'内核诊断', noSource:'暂无软件源', settings:'设置', plan:'卸载确认 · 规划预览'
};
const baseState=()=>({section:0,selected:0,filter:0,search:'',sort:2,empty:false,scanning:false,error:false,compact:false,
 path:paths[1],result:'blocked',granted:false,step:0,added:false,enabled:false,modal:'',duration:12480,noSource:false,scene:'overview',picked:[true,true,false]});
let state=baseState(), toastTimer, scanTimer, busyTimer;
const traffic='<div class="lights" aria-hidden="true"><i></i><i></i><i></i></div>';
const sizeOf=mb=>mb>=1000?Number((mb/1000).toFixed(2))+' GB':mb+' MB';
const appImage=a=>a.source===3?'<span class="glyph">'+icon('term',a.id===state.selected?22:19)+'</span>':'<img class="app-pic" src="icons/'+a.file+'.png" alt="">';
const iconBtn=(id,key,title,cls='round',attr='')=>`<button class="${cls}" data-act="${id}" title="${title}" aria-label="${title}" ${attr}>${icon(key,cls.includes('dismiss')?14:17)}</button>`;
const dismiss=()=>iconBtn('close','close','关闭','plain dismiss');
const pair=(term,def)=>`<div class="pair"><dt>${term}</dt><dd>${def}</dd></div>`;
function toast(msg) {
 clearTimeout(toastTimer);
 $('#toast').textContent=msg;
 toastTimer=setTimeout(()=>$('#toast').textContent='',3000);
}
function nav(){
 $('#sidebar').innerHTML=traffic+`<div class="brand">${mark(36)}OhMyMac</div>
 <nav aria-label="主要页面">${sections.map((label,i)=>`<button class="side-link" data-act="nav:${i}" ${state.section===i?'aria-current="page"':''}>${icon(['grid','shield','chip'][i],18)}${label}</button>`).join('')}</nav>
 <button class="status-link" data-act="nav:2" title="查看内核诊断"><i class="dot"></i>内核运行正常${icon('right',12)}</button>
 <button class="side-link" data-act="settings">${icon('gear',18)}设置</button>`;
}
function menu(name,options,current=-1) {
 return `<div class="popup" id="${name}" hidden>${options.map((t,i)=>`${i===3?'<hr>':''}<button data-act="${name}:${i}"><i>${current===i?icon('check',14):''}</i>${t}</button>`).join('')}</div>`;
}
function toolbar(title,tools,status='') {
 return `<header class="toolbar"><h1>${title}</h1>${status}<div class="cluster push">${tools}</div></header>`;
}
function inventory() {
 const status=state.scanning?'正在扫描…':state.error?'更新失败':state.empty?'':icon('ok',14)+'已同步';
 return toolbar(sections[0],`
 <div class="field search">${icon('search',16,2.2)}
 <input id="query" type="search" placeholder="搜索软件" aria-label="搜索名称、版本、Bundle ID 或路径" title="搜索名称、版本、Bundle ID 或路径" value="${esc(state.search)}">
 <kbd ${state.search?'hidden':''}>⌘F</kbd>${iconBtn('clear','close','清空搜索','plain',!state.search?'hidden':'')}</div>
 <div class="menu-host">${iconBtn('menu:sort','sort','排序与筛选','round','aria-expanded="false" aria-controls="sort"')}
 ${menu('sort',['按名称 A–Z','按来源分组','按占用空间','重置筛选'],state.sort)}</div>
 ${iconBtn('scan','refresh','重新扫描','round'+(state.scanning?' spin':''),state.scanning?'disabled':'')}`,
 `<span class="status row" role="status">${status}</span>`)+`<div id="inventory"></div>`;
}
function inventoryItems() {
 return state.empty?[]:state.compact?[...records,longApp]:records;
}
const matches=(item,n)=>!n||(n===1?item.source<3:item.source===n);
function filteredItems(){
 const q=state.search.toLowerCase().trim();
 const byName=(a,b)=>a.name.localeCompare(b.name);
 return inventoryItems().filter(a=>matches(a,state.filter)&&[a.name,a.version,a.bundle||'',a.path].some(t=>t.toLowerCase().includes(q)))
 .sort((a,b)=>(state.sort===2?b.mb-a.mb:state.sort===1?a.source-b.source:0)||byName(a,b));
}
function inspector(a,overlay) {
 return `<section class="inspector" aria-label="软件详情" ${overlay?'role="dialog" aria-modal="true"':''}>
 ${dismiss()}<div class="scroll">
 <div class="identity" style="--halo:${a.halo}">${appImage(a)}<h2>${a.name}</h2><p>版本 ${a.version}</p></div>
 <dl class="meta">
 ${pair('来源',sources[a.source])}${pair('架构',a.arch)}${pair('磁盘占用',sizeOf(a.mb))}
 ${a.bundle?pair('Bundle ID','<code class="'+(a.bundle.length>22?'long-code':'')+'">'+a.bundle+'</code>'):''}
 ${pair('安全策略',a.source===1?icon('lock',14)+' 受系统保护':'废纸篓优先')}</dl>
 <div class="install"><div class="row">安装路径${iconBtn('copy','copy','复制路径','plain push')}</div><code>${a.path}</code></div>
 </div><button data-act="finder" class="primary">${icon('folder')}在 Finder 中显示</button></section>`;
}
function table(list){
 if(!list.length){
   const first=state.empty, loading=first&&state.scanning;
   return `<div class="empty"><div class="empty-art" aria-hidden="true"><i></i><i></i><i></i><i></i></div>
   <h2>${loading?'正在扫描软件…':first?'尚无软件记录':'没有匹配的软件'}</h2>
   <p>${first?'扫描「应用程序」和 Homebrew，建立本机软件清单。':state.search?'未找到与“'+esc(state.search)+'”匹配的名称、版本或路径。':'试试其他来源，或清除当前筛选。'}</p>
   ${loading?'':`<button class="primary" data-act="${first?'scan':'reset'}">${first?'立即扫描':'清除筛选'}</button>`}</div>`;
 }
 return `<div class="table">
 <div class="head">${['名称','来源','占用空间'].map((t,i)=>`<button data-act="sort:${i}" aria-label="${t}${['升序','分组','降序'][i]}">${t}${state.sort===i?icon(i===2?'down':'up',12,2):''}</button>`).join('')}</div>
 <div class="scroll" id="items" aria-label="软件列表">${list.map(a=>`<button class="app-row" data-act="item:${a.id}" aria-pressed="${state.selected===a.id}" title="${a.name} · ${a.path}">
 <span class="row">${appImage(a)}<span class="name"><span class="cut">${a.name}</span><small class="cut">${a.version}</small></span></span>
 <span class="source row">${sources[a.source]}${a.source===1?icon('lock',13):''}</span><span class="size">${sizeOf(a.mb)}</span></button>`).join('')}</div>
 <footer class="row listfoot" role="status"><span>${list.length===inventoryItems().length?'共 '+list.length:'显示 '+list.length+' / '+inventoryItems().length} 项</span>
 <span class="push">${state.scanning?'正在读取 Homebrew · 1 / 2':state.sort===2?'按占用空间排序':state.sort===1?'按来源分组':'按名称排序'}</span></footer></div>`;
}
function drawList(restoreScroll=false) {
 const section=$('#inventory');
 if(!section)return;
 const top=restoreScroll?$('#items')?.scrollTop:0;
 const list=filteredItems();
 const selected=list.find(a=>a.id===state.selected);
 const float=selected&&$('#stage').clientWidth<1028;
 const tabs=filters.map((t,i)=>`<button data-act="filter:${i}" aria-pressed="${i===state.filter}" title="${i===2?'App Store 是应用程序的子集':t}">${t}<small>${inventoryItems().filter(a=>matches(a,i)).length}</small></button>`).join('');
 section.innerHTML=`<div class="filters" role="group" aria-label="按软件来源筛选">${tabs}</div>
 ${state.error?`<div class="callout row" role="alert"><span class="bad">${icon('warn',16)} 扫描未完成</span>无法读取 Homebrew，已保留上次结果。<button class="soft-link push" data-act="scan">重试</button></div>`:''}
 <div class="catalog"><div class="results">${table(list)}</div>${selected&&!float?inspector(selected,false):''}</div>`;
 $('#floating').innerHTML=float?'<div class="scrim" data-act="close"></div>'+inspector(selected,true):'';
 if(top&&$('#items')) $('#items').scrollTop=top;
 if(float && !state.modal && !document.body.classList.contains('export')) $('#floating .dismiss').focus({preventScroll:true});
 if(!state.modal) syncFocus();
}

function safety(){
 const {granted,path,result}=state;
 const rows=[
  ['trash','废纸篓优先','确认后移入，可从废纸篓恢复。'],
  ['ok','精确匹配','按 Bundle ID 或容器匹配，默认选中。'],
  ['eye','可能相关','仅名称相似，需手动选择。']
 ];
 const messages={
 blocked:['lock','bad','已拦截','系统路径受保护，请选择其他位置。'],
 allowed:['ok','good','校验通过','此示例可在确认后移入废纸篓。'],
 invalid:['warn','warn','路径不完整','请输入以 / 开头的绝对路径。'],
 unknown:['info','muted','仅作演示','请从示例路径中选择，原型无法判断真实文件是否安全。'],
 idle:['info','muted','等待校验','选取示例路径，或输入一个绝对路径。']
 };
 const [key,tint,title,detail]=messages[result];
 return toolbar('安全卸载',iconBtn('check-access','refresh','刷新权限状态'))+`
 <div class="scroll page-scroll"><div class="page">
 <div class="permission row">
  ${featureArt('crystal',86)}
  <div class="fill"><div class="row"><h2>完全磁盘访问权限</h2>
   <small class="cluster ${granted?'good':'warn'}">${icon(granted?'ok':'info',14)}${granted?'已授权':'未授权'}</small></div>
   <p>${granted?'已获得受保护目录的读取权限。':'仍可校验路径，扫描时将跳过受保护的目录。'}</p></div>
  <div class="cluster"><button class="${granted?'btn':'soft-link'}" data-act="guide">${icon('book',16)}${granted?'权限说明':'图文说明'}</button>
  ${granted?'':'<button class="primary" data-act="coach">分步引导</button>'}</div>
 </div>
 <div class="section-head row"><h3><label for="probe">路径安全校验</label></h3>
 <div class="menu-host push"><button class="soft-link" data-act="menu:examples" aria-expanded="false" aria-controls="examples">示例路径${icon('down',13)}</button>
 ${menu('examples',['用户应用','受保护的系统应用','较长的缓存路径','空路径'],paths.indexOf(path))}</div></div>
 <section class="group probe">
 <div class="row"><div class="field fill">${icon('folder')}<input id="probe" value="${esc(path)}" placeholder="输入绝对路径" aria-describedby="explanation" ${result==='invalid'?'aria-invalid="true"':''}></div>
 <button class="${granted?'primary':'btn'}" data-act="validate">校验路径</button></div>
 <div class="row result" id="explanation" role="status"><strong class="cluster ${tint}">${icon(key,16)}${title}</strong><span>${detail}</span></div>
 </section>
 <p class="caption">校验只检查路径，不会移动或删除文件。</p>
 <div class="section-head row"><h3>移除规则</h3><small class="push">关联文件扫描尚未开放</small></div>
 <div class="group">${rows.map(([key,title,copy])=>`<div class="group-row row"><span class="blue">${icon(key,18)}</span><b>${title}</b><span class="muted push">${copy}</span></div>`).join('')}</div>
 </div></div>`;
}
function diagnostics() {
 const providers=[['grid','应用程序','app_bundle'],['box','Homebrew','homebrew']];
 return toolbar('内核诊断','<button class="btn" data-act="heartbeat">'+icon('refresh',16)+'刷新心跳</button>')+`
 <div class="scroll page-scroll"><div class="page">
  <div class="core">${featureArt('processor',86)}<h2>Rust Core 0.1.0</h2>
   <span class="cluster good" role="status">${icon('ok',15)}UniFFI 连接正常</span>
  </div>
  <div class="section-head"><h3>运行环境</h3></div>
  <dl class="group environment">${[['宿主架构','aarch64'],['构建目标','aarch64-macos'],['桥接方式','Mozilla UniFFI'],['桥接框架','OhMyMacCoreFFI.xcframework'],['运行时长',state.duration.toLocaleString('en-US')+' ms']].map(([k,v])=>pair(k,'<code>'+v+'</code>')).join('')}</dl>
  <div class="section-head row"><h3>已注册软件源</h3><small>${state.noSource?0:providers.length}</small></div>
  <div class="group">${state.noSource?'<div class="group-row row muted">'+icon('info')+'当前没有注册的软件源。</div>':providers.map(([key,title,id])=>`<div class="group-row row"><span class="blue">${icon(key)}</span><b>${title}</b><code class="push muted">${id}</code></div>`).join('')}</div>
 </div></div>`;
}
function settings(){
 return `<div class="settings sheet scroll" role="dialog" aria-label="设置" aria-modal="true">
 <div class="titlebar">${traffic}<h3>设置</h3>${dismiss()}</div>
 <div class="core">${mark(72)}<h2>OhMyMac</h2></div>
 <dl class="group">${pair('技术架构','SwiftUI · Swift 6 · Rust (UniFFI)')}${pair('分发方式','非沙盒独立分发')}${pair('芯片平台','Apple Silicon')}</dl></div>`;
}
const copyActions=()=>`<div class="cluster"><button class="soft-link" data-act="copy">${icon('copy',14)}复制路径</button><button class="soft-link" data-act="finder">${icon('folder',15)}在 Finder 中显示</button></div>`;
const mockToggle=on=>`<i class="switch ${on?'on':''}" aria-hidden="true"></i>`;
function guide(){
 return `<div class="sheet guide scroll" role="dialog" aria-label="完全磁盘访问权限" aria-modal="true">${dismiss()}
 <div class="row dialog-title">${featureArt('crystal',52)}<div><h2>完全磁盘访问权限</h2><p>用于检查受保护的应用数据。也可以稍后再设置。</p></div></div>
 ${state.granted?'<div class="row good granted">'+icon('ok')+'已授权，可读取受保护目录。</div>':''}
 <ol class="steps">
 <li><div class="row"><div class="fill"><h3>打开系统设置</h3><p>隐私与安全性 › 完全磁盘访问权限</p></div><button class="primary" data-act="coach">打开系统设置 ${icon('external',14)}</button></div></li>
 <li><h3>添加并开启 OhMyMac</h3>
 <div class="demo row"><div class="mini-list"><div class="row">${mark(26)}OhMyMac<span class="push">${mockToggle(true)}</span></div><div class="muted">${icon('plus',14)}　${icon('minus',14)}</div></div>
 <div class="fill"><p>若列表中没有应用，可将其拖入列表，或点「＋」后按 ⌘⇧G 粘贴路径。</p><code>/Applications/OhMyMac.app</code>${copyActions()}</div></div></li>
 <li><h3>退出并重新打开</h3><p>按系统提示验证身份，然后选择“退出并重新打开”。</p></li>
 <li><div class="row"><div class="fill"><h3>返回后验证权限</h3><p>切回 OhMyMac 时会自动检测。</p></div><button class="btn" data-act="check-access">重新检测</button></div></li></ol>
 <footer class="row"><span class="cluster ${state.granted?'good':'warn'}">${icon(state.granted?'ok':'info',16)}${state.granted?'已授权':'尚未授权'}</span><button class="btn push" data-act="close">${state.granted?'完成':'稍后设置'}</button></footer>
 </div>`;
}

function coach(){
 const {step,added,enabled}=state;
 const titles=['进入完全磁盘访问权限','添加 OhMyMac','打开应用开关','退出并重新打开','权限已开启'];
 const info=[
 '在“隐私与安全性”中选择“完全磁盘访问权限”。',
 '将应用拖入示意列表，或点「＋」后按 ⌘⇧G 粘贴路径。列表中已有时可直接继续。',
 '找到 OhMyMac，开启右侧开关，按系统提示验证并允许访问。',
 '按系统提示重新打开 OhMyMac，然后确认权限状态。',
 'OhMyMac 已检测到授权，可读取受保护的应用目录。'
 ];
 const pict=(file,label,on)=>`<div class="system-row row"><img width="32" height="32" src="icons/${file}.png" alt="">${label}<span class="push">${mockToggle(on)}</span></div>`;
 const system=`<div class="scene-window system">
 <aside>${traffic}<div class="field">${icon('search',14)}搜索</div>
 ${['通用','外观','桌面与程序坞','隐私与安全性','键盘'].map((t,i)=>`<div class="system-item row ${i===3?'chosen':''}">${icon(['gear','sun','window','shield','grid'][i],17)}${t}</div>`).join('')}</aside>
 <div class="system-content"><h3 class="row">${icon('left',16)} ${step?'完全磁盘访问权限':'隐私与安全性'}</h3>
 <p class="muted">${step?'允许下列应用访问包括邮件、信息和浏览记录在内的数据。':'选择要管理的隐私项目。'}</p>
 <div class="group ${step<2?'spotlight':''}" id="drop">
 ${!step?`<button class="system-row" data-act="next">${icon('shield')}完全磁盘访问权限<span class="push">${icon('right',15)}</span></button>`:`
 ${pict('terminal','终端',false)}${pict('xcode','Xcode',false)}
 ${added?`<div class="system-row row ${step===2?'spotlight':''}">${mark(26)}OhMyMac<button class="push" data-act="toggle-access" role="switch" aria-label="OhMyMac 完全磁盘访问权限示意" aria-checked="${enabled}">${mockToggle(enabled)}</button></div>`:
 '<button class="drop-zone" data-act="add">将 OhMyMac 拖放到这里</button>'}
 <div class="system-row cluster">${iconBtn('add','plus','添加 OhMyMac','plain',added?'disabled':'')}${iconBtn('remove','minus','移除示例','plain',added?'':'disabled')}</div>`}
 </div>
 <small class="simulation">系统设置示意图 · 仅供演示</small></div></div>`;
 return `<div class="coaching" role="dialog" aria-label="磁盘权限分步引导" aria-modal="true">${step<4?system:''}
 <div class="coach sheet scroll">${dismiss()}<header class="row">${mark(26)}<b>磁盘权限引导</b><small>${step<4?step+1+' / 4':'已完成'}</small></header>
 ${step<4?'<div class="progress">'+[0,1,2,3].map(n=>'<i class="'+(step>=n?'filled':'')+'"></i>').join('')+'</div>':'<div class="core">'+featureArt('crystal',72)+'</div>'}
 <h2>${titles[step]}</h2><p>${info[step]}</p>
 ${[
 '<button class="drag row" data-act="next">'+icon('shield')+'完全磁盘访问权限<span class="push">'+icon('right')+'</span></button>',
 '<button class="drag row" draggable="true" data-act="add" title="拖到示意列表，或点击添加">'+mark(34)+'OhMyMac.app<span class="push muted">'+(added?icon('ok'):icon('grip'))+'</span></button>'+copyActions(),
 '<button class="drag row" data-act="toggle-access">'+mark(32)+'OhMyMac<span class="push">'+mockToggle(enabled)+'</span></button>',
 '<div class="drag row">'+icon('info')+'演示不会退出或重启任何应用。</div>',''
 ][step]}
 <div class="coach-actions row">${step>0&&step<4?'<button class="btn" data-act="prev">上一步</button>':''}
 <button class="primary push" data-act="next">${['下一步','下一步','下一步','模拟重新打开','完成'][step]}</button></div>
 ${step===4?'':`<footer class="row"><small>${enabled?'等待重新打开':'等待授权'}</small><button class="soft-link push" data-act="reopen">重开设置</button><button class="soft-link" data-act="check-access">重新检测</button></footer>`}
 </div></div>`;
}
const planRows=[
 ['Xcode.app','/Applications/',12800],
 ['com.apple.dt.Xcode','~/Library/Caches/',240],
 ['Xcode Archive Notes','~/Library/Application Support/',16]
];
function plan(){
 const parts=planRows.map(([t,p,mb],i)=>`<label class="group-row row"><input type="checkbox" data-choice="${i}" ${state.picked[i]?'checked':''}><span class="fill"><b>${t}</b><br><code class="muted">${p}</code></span>${sizeOf(mb)}</label>`);
 const total=planRows.reduce((sum,r,i)=>sum+(state.picked[i]?r[2]:0),0);
 return `<div class="plan sheet scroll" role="dialog" aria-label="卸载确认 · 规划预览" aria-modal="true">${dismiss()}
 <div class="dialog-title row">${appImage(records[0])}<div><h2>确认移入废纸篓</h2><p>Xcode 与关联文件 · 规划预览，不会执行卸载</p></div></div>
 <h3>已确认关联</h3><div class="group">${parts.slice(0,2).join('')}</div>
 <h3>可能相关 <small>需手动选择</small></h3><div class="group">${parts[2]}</div>
 <p class="row caption">${icon('lock',14)}已跳过受保护的系统文件</p>
 <footer class="row"><div class="fill" role="status">已选 ${state.picked.filter(Boolean).length} 项 · ${Number((total/1000).toFixed(3))} GB<br><small>可从废纸篓恢复。</small></div>
 <button class="btn" data-act="close">取消</button><button class="destructive" data-act="simulate" ${total?'':'disabled'}>移入废纸篓</button></footer></div>`;
}

function syncFocus(){
 const modal=Boolean(state.modal),floating=$('#floating').childElementCount>0;
 $('#window').inert=modal;
 $('#content').inert=floating;
 $('#sidebar').inert=floating;
}
function review(){
 const dark=document.documentElement.dataset.theme==='dark';
 $('#review').innerHTML=`<label>${icon('grid',14)}<select id="jump" aria-label="预览场景">${Object.entries(scenes).map(([k,v])=>`<option value="${k}" ${k===state.scene?'selected':''}>${v}</option>`).join('')}</select></label><i></i>
 <button data-act="theme" aria-label="切换为${dark?'浅':'深'}色" title="切换外观">${icon(dark?'sun':'moon',16)}<span>${dark?'浅色':'深色'}</span></button>
 <button data-act="size" aria-label="切换窗口尺寸" title="切换窗口尺寸">${icon('window',16)}<span>${state.compact?'标准窗口':'小窗口'}</span></button>`;
}
function renderDialog(){
 const modal=state.modal,coachMode=modal==='coach';
 $('#window').style.visibility=coachMode?'hidden':'';
 $('#scene').classList.toggle('is-coach',coachMode);
 $('#scene').innerHTML=modal?({guide,coach,plan,settings})[modal]():'';
 syncFocus();
 if(modal && !document.body.classList.contains('export')) $('#scene .dismiss')?.focus({preventScroll:true});
}
function render(){
 const oldTop=$('#items')?.scrollTop;
 $('#stage').classList.toggle('compact',state.compact);
 $('#floating').innerHTML='';
 nav();
 $('#content').innerHTML=[inventory,safety,diagnostics][state.section]();
 drawList();
 if(oldTop&&$('#items'))$('#items').scrollTop=oldTop;
 renderDialog();
 review();
}
function jump(scene){
 clearTimeout(scanTimer);
 clearTimeout(busyTimer);
 $('#toast').textContent='';
 state=baseState();
 if(!Object.hasOwn(scenes,scene))scene='overview';
 state.scene=scene;
 if(['safety','granted','guide','coach','done','plan'].includes(scene))state.section=1;
 if(['diagnostics','noSource'].includes(scene))state.section=2;
 if(['guide','coach','settings','plan'].includes(scene))state.modal=scene;
 if(scene==='granted'||scene==='done')Object.assign(state,{granted:true,result:'allowed',path:paths[0]});
 if(scene==='done')Object.assign(state,{modal:'coach',step:4});
 if(scene==='coach')state.step=1;
 if(scene==='miss')state.search='Cloud Atlas';
 if(scene==='compact')Object.assign(state,{selected:longApp.id,compact:true});
 state.noSource=scene==='noSource';
 state.empty=scene==='empty';
 state.scanning=scene==='scanning';
 state.error=scene==='error';
 render();
 if($('#items'))$('#items').scrollTop=0;
 if(scene==='compact')$('[data-act="item:'+longApp.id+'"]')?.scrollIntoView({block:'center'});
}
function openModal(which){
 state.anchor=document.activeElement?.dataset.act;
 state.modal=which;
 if(which==='coach'){
  state.step=state.granted?4:0;state.added=state.enabled=state.granted;
 }
 state.scene=which;
 renderDialog();review();
}
function closeOverlay(){
 if(state.modal){
  state.modal='';
  state.scene=state.section===0?'overview':state.section===2?'diagnostics':state.granted?'granted':'safety';
  render();
  const origin=[...document.querySelectorAll('[data-act]')].find(b=>b.dataset.act===state.anchor);
  (origin||$('#floating .dismiss')||$('#content')).focus({preventScroll:true});
 }else if($('#window .inspector')){
  const prev=state.selected;
  state.selected=null;drawList(true);
  $('[data-act="item:'+prev+'"]')?.focus({preventScroll:true});
 }
}
function validate(){
 const v=state.path.trim();
 state.result=!v.startsWith('/')?'invalid':
 /^\/(System|bin|sbin)(\/|$)/.test(v)||['/','/Applications','/Library','/Users'].includes(v)?'blocked':
 [paths[0],paths[2]].includes(v)?'allowed':'unknown';
 $('#content').innerHTML=safety();
 $('#probe').focus({preventScroll:true});
}
async function copyPath(path){
 try{await navigator.clipboard.writeText(path); toast('已复制示例路径')}
 catch{
  const node=document.createElement('textarea');node.value=path;document.body.append(node);node.select();
  const ok=document.execCommand('copy');node.remove();toast(ok?'已复制示例路径':'请选中示例路径并按 ⌘C');
 }
}
function refresh(){
 if(state.scanning)return;
 state.scanning=true;state.error=false;
 const top=$('#items')?.scrollTop;
 if(!state.section)render();
 scanTimer=setTimeout(()=>{
  const first=state.empty;
  state.scanning=false;state.empty=false;
  if(first)state.selected=null;
  if(!state.section&&!state.modal){
   state.scene='overview';render();
   if(top&&$('#items'))$('#items').scrollTop=top;
   toast('已同步 '+inventoryItems().length+' 项软件');
  }
 },1500);
}
function setAppearance(theme){
 document.documentElement.dataset.theme=theme;
 review();
}
function closeMenus(){
 $('#row-tools')?.remove();
 document.querySelectorAll('.popup').forEach(menu=>{menu.hidden=true;menu.previousElementSibling.setAttribute('aria-expanded','false')});
}
function act(action){
 const [key,n]=action.split(':'), index=Number(n);
 const selected=inventoryItems().find(a=>a.id===state.selected);
 const path=key==='rowfinder'||key==='rowcopy'?inventoryItems().find(a=>a.id===index)?.path:state.modal?'/Applications/OhMyMac.app':selected?.path;
 if(key!=='menu')closeMenus();
 switch(key){
 case 'nav':
  state.section=index;
  state.scene=['overview',state.granted?'granted':'safety','diagnostics'][index];
  if(index===0&&$('#stage').clientWidth<1028)state.selected=null;
  render();$('#content').focus({preventScroll:true});break;
 case 'theme':
  setAppearance(document.documentElement.dataset.theme==='dark'?'light':'dark');
  $('[data-act="theme"]').focus();break;
 case 'size':
  state.compact=!state.compact;
  if(state.selected===longApp.id)state.selected=3;
  if(!state.section&&!state.modal)state.scene=state.compact?'compact':'overview';
  render();break;
 case 'settings':case 'guide':case 'coach':openModal(key);break;
 case 'close':closeOverlay();break;
 case 'menu':{
  const p=$('#'+n);const show=p.hidden;
  closeMenus();
  if(show){p.hidden=false;p.previousElementSibling.setAttribute('aria-expanded','true');p.querySelector('button').focus()}
  break;
 }
 case 'sort':case 'filter':case 'reset':case 'clear':
  if(key==='sort'&&index<3)state.sort=index;
  else if(key==='filter')state.filter=index;
  else{state.search='';if(key!=='clear')state.filter=0}
  if(!filteredItems().some(a=>a.id===state.selected))state.selected=null;
  render();if($('#items'))$('#items').scrollTop=0;
  if(key==='clear')$('#query').focus();
  else if(key==='filter')$('[data-act="'+action+'"]').focus();
  else $('[data-act="menu:sort"]')?.focus();
  break;
 case 'item':
  state.selected=state.selected===index?null:index;
  drawList(true);
  if(!$('#floating .inspector'))$('[data-act="'+action+'"]').focus({preventScroll:true});
  break;
 case 'scan':refresh();break;
 case 'rowcopy':case 'copy':if(path)copyPath(path);break;
 case 'rowfinder':case 'finder':toast('Finder 定位演示 · '+path);break;
 case 'examples':state.path=paths[index];validate();break;
 case 'validate':validate();break;
 case 'heartbeat':case 'check-access':{
  const control=$(state.modal?'#scene [data-act="'+key+'"]':'#content [data-act="'+key+'"]');
  if(control){control.disabled=true;control.classList.add('spin')}
  busyTimer=setTimeout(()=>{
   if(control){control.disabled=false;control.classList.remove('spin')}
   if(key==='heartbeat'&&state.section===2){state.duration+=3500;$('#content').innerHTML=diagnostics();toast('心跳已刷新')}
   else if(key==='check-access')toast(state.granted?'已检测到授权':'尚未检测到授权');
  },530);break;
 }
 case 'add':state.added=true;renderDialog();toast('已在示意列表中添加 OhMyMac');break;
 case 'remove':state.enabled=state.added=false;state.step=1;renderDialog();break;
 case 'toggle-access':state.enabled=!state.enabled;renderDialog();break;
 case 'prev':state.step=Math.max(0,state.step-1);renderDialog();break;
 case 'reopen':state.step=0;renderDialog();break;
 case 'next':
  if(state.step===4){closeOverlay();break}
  if(state.step===1&&!state.added){toast('请将应用拖入示意列表，或点加号添加');break}
  if(state.step===2&&!state.enabled){toast('请在示意列表或引导卡片中打开开关');break}
  state.step++;
  if(state.step===4&&!state.enabled){state.step=2;renderDialog();toast('请先打开示意开关');break}
  if(state.step===4){state.granted=true;state.scene='done';review()}
  renderDialog();break;
 case 'simulate':closeOverlay();toast('已完成确认演示，未移动任何文件');break;
 }
}
document.addEventListener('click',e=>{
 const button=e.target.closest('[data-act]');
 if(button&&!button.disabled)act(button.dataset.act);
 else if(!e.target.closest('.popup'))closeMenus();
});
document.addEventListener('input',e=>{
 const el=e.target;
 if(el.id==='query'){
  state.search=el.value;
  $('.search kbd').hidden=!!el.value;
  $('.search .plain').hidden=!el.value;
  if(!filteredItems().some(a=>a.id===state.selected))state.selected=null;
  drawList();
 }
 if(el.id==='probe'){
  state.path=el.value;state.result='idle';el.removeAttribute('aria-invalid');
  $('#explanation').textContent='路径已更改，请重新校验。';
 }
});
document.addEventListener('change',e=>{
 const el=e.target;
 if(el.id==='jump')jump(el.value);
 if(el.dataset.choice!==undefined){
  state.picked[+el.dataset.choice]=el.checked;
  renderDialog();$('[data-choice="'+el.dataset.choice+'"]').focus();
 }
});
document.addEventListener('dragstart',e=>{if(e.target.matches('[draggable=true]'))e.dataTransfer.setData('text/plain','OhMyMac.app')});
document.addEventListener('dragover',e=>{if(e.target.closest('#drop'))e.preventDefault()});
document.addEventListener('drop',e=>{e.preventDefault();if(e.target.closest('#drop')&&state.step===1)act('add')});
document.addEventListener('keydown',e=>{
 const cmd=e.metaKey||e.ctrlKey,key=e.key;
 const modal=$('#scene [role=dialog]')||$('#floating .inspector');
 const popup=$('.popup:not([hidden])');
 if(key==='Escape'){
  e.preventDefault();
  if(popup){const target=popup.id==='row-tools'?$('[data-act="item:'+popup.dataset.row+'"]'):popup.previousElementSibling;closeMenus();target?.focus()}
  else if(e.target.id==='query'&&state.search)act('clear');
  else closeOverlay();
  return;
 }
 if(key==='Tab'&&modal&&modal.contains(e.target)){
  const tabbables=[...modal.querySelectorAll('input:not(:disabled),button:not(:disabled)')].filter(n=>n.getClientRects().length);
  if((e.shiftKey&&e.target===tabbables[0])||(!e.shiftKey&&e.target===tabbables.at(-1))){
   e.preventDefault();tabbables[e.shiftKey?tabbables.length-1:0]?.focus();
  }
 }
 if(cmd&&key===','&&!modal){e.preventDefault();openModal('settings')}
 if(cmd&&key.toLowerCase()==='f'&&!state.section&&!modal){e.preventDefault();$('#query').focus();$('#query').select()}
 if(key==='Enter'&&e.target.id==='probe'&&!e.isComposing){e.preventDefault();validate()}
 if(['ArrowUp','ArrowDown'].includes(key)&&(e.target.matches('.app-row')||popup)){
  e.preventDefault();
  const step=key==='ArrowUp'?-1:1;
  const nodes=[...document.querySelectorAll(popup?'.popup:not([hidden]) button':'.app-row')];
  const target=nodes[nodes.indexOf(e.target)+step];
  if(target){
   if(!popup&&$('#stage').clientWidth>=1028){
    const id=target.dataset.act;
    state.selected=Number(id.split(':')[1]);drawList(true);$('[data-act="'+id+'"]').focus();
   }else target.focus();
  }
 }
});
document.addEventListener('contextmenu',e=>{
 const row=e.target.closest('.app-row');
 if(!row)return;
 e.preventDefault();
 closeMenus();
 const id=row.dataset.act.split(':')[1];
 const tools=document.createElement('div');
 tools.className='popup';
 tools.id='row-tools';
 tools.dataset.row=id;
 tools.innerHTML='<button data-act="rowfinder:'+id+'">'+icon('folder')+'在 Finder 中显示</button><button data-act="rowcopy:'+id+'">'+icon('copy')+'复制安装路径</button>';
 document.body.append(tools);
 const rect=row.getBoundingClientRect();
 tools.style.left=Math.min(innerWidth-tools.offsetWidth-8,e.clientX||rect.left+30)+'px';
 tools.style.top=Math.min(innerHeight-tools.offsetHeight-8,e.clientY||rect.bottom)+'px';
 tools.firstElementChild.focus();
});
document.addEventListener('focusin',e=>{if(!e.target.closest('.menu-host,.popup'))closeMenus()});
const query=new URLSearchParams(location.search);
const preset=window.OHMYMAC_PREVIEW||{};
if(query.has('export')||preset.export)document.body.classList.add('export');
setAppearance(query.get('theme')||preset.theme||'light');
jump(query.get('scene')||preset.scene||'overview');
let narrow=$('#stage').clientWidth<1028;
new ResizeObserver(()=>{
 const next=$('#stage').clientWidth<1028;
 if(narrow!==next){narrow=next;drawList(true)}
}).observe($('#stage'));

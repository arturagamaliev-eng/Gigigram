const chats = [
 {id:1,name:"Обране",preview:"Зберігайте важливі повідомлення",time:"20:42",kind:"personal",color:"#65aadd",letter:"★",unread:""},
 {id:2,name:"Друзі",preview:"Максим: Побачимось завтра",time:"20:31",kind:"groups",color:"#e5a04b",letter:"Д",unread:"2"},
 {id:3,name:"Новини технологій",preview:"Нові оновлення вже доступні",time:"19:58",kind:"channels",color:"#7a9cda",letter:"Н",unread:"5"},
 {id:4,name:"Олексій",preview:"Добре, дякую!",time:"18:46",kind:"personal",color:"#60b99c",letter:"О",unread:""},
 {id:5,name:"Ігровий чат",preview:"Андрій: Хто сьогодні грає?",time:"17:20",kind:"groups",color:"#ad86c7",letter:"І",unread:""}
];
let activeFilter="all", activeChat=null;
const $=id=>document.getElementById(id);
function renderChats(){
 const q=$("searchInput").value.trim().toLowerCase();
 const list=chats.filter(c=>(activeFilter==="all"||c.kind===activeFilter)&&(`${c.name} ${c.preview}`.toLowerCase().includes(q)));
 $("chatList").innerHTML=list.length?list.map(c=>`<div class="chat-row" data-id="${c.id}"><div class="avatar" style="background:${c.color}">${c.letter}</div><div class="chat-main"><div class="chat-line"><span class="chat-name">${c.name}</span><span class="chat-time">${c.time}</span></div><div class="chat-line"><span class="chat-preview">${c.preview}</span>${c.unread?`<span class="unread">${c.unread}</span>`:""}</div></div></div>`).join(""):`<div class="empty">Чатів не знайдено</div>`;
 document.querySelectorAll(".chat-row").forEach(row=>row.addEventListener("click",()=>openChat(Number(row.dataset.id))));
}
function showInfo(title,text){$("dialogTitle").textContent=title;$("dialogText").textContent=text;$("infoDialog").showModal()}
function openChat(id){activeChat=chats.find(c=>c.id===id);$("headName").textContent=activeChat.name;$("headAvatar").textContent=activeChat.letter;$("headAvatar").style.background=activeChat.color;$("messages").innerHTML=`<div class="bubble">Це демонстраційний чат GigiGram.<time>20:40</time></div><div class="bubble mine">Інтерфейс уже працює!<time>20:41 ✓✓</time></div>`;$("chatView").hidden=false}
function closeChat(){$("chatView").hidden=true;activeChat=null}
document.querySelectorAll(".tab").forEach(t=>t.addEventListener("click",()=>{document.querySelectorAll(".tab").forEach(x=>x.classList.remove("active"));t.classList.add("active");activeFilter=t.dataset.filter;renderChats()}));
$("searchBtn").onclick=()=>{$("searchWrap").hidden=!$("searchWrap").hidden;if(!$("searchWrap").hidden)$("searchInput").focus();else $("searchInput").value="";renderChats()};
$("searchInput").addEventListener("input",renderChats);
function drawer(open){$("drawer").hidden=!open;$("shade").hidden=!open}
$("menuBtn").onclick=()=>drawer(true);$("closeDrawer").onclick=()=>drawer(false);$("shade").onclick=()=>drawer(false);
document.querySelectorAll(".drawer-row[data-action]").forEach(b=>b.onclick=()=>{drawer(false);const a=b.dataset.action;if(a==="deleted")showInfo("Історія видалених повідомлень","Функція буде підключена після інтеграції з Telegram. У цьому демо реальні повідомлення не зберігаються.");if(a==="settings")showInfo("Налаштування","Налаштування клієнта з’являться на наступному етапі.");if(a==="about")showInfo("Про GigiGram","Демонстраційна вебоболонка. Поки не підключена до Telegram.")});
$("backBtn").onclick=closeChat;$("dialogClose").onclick=()=>$("infoDialog").close();
$("messageForm").addEventListener("submit",e=>{e.preventDefault();const v=$("messageInput").value.trim();if(!v)return;const el=document.createElement("div");el.className="bubble mine";el.textContent=v;const time=document.createElement("time");time.textContent="зараз ✓";el.appendChild(time);$("messages").appendChild(el);$("messages").scrollTop=$("messages").scrollHeight;$("messageInput").value=""});
$("composeBtn").onclick=()=>showInfo("Нове повідомлення","Пошук контактів стане доступним після підключення Telegram.");
$("moreBtn").onclick=()=>showInfo("GigiGram","Це перша демоверсія інтерфейсу.");
document.querySelectorAll(".bottom-item").forEach(b=>b.onclick=()=>{document.querySelectorAll(".bottom-item").forEach(x=>x.classList.remove("selected"));b.classList.add("selected");if(b.textContent.includes("Налаштування"))showInfo("Налаштування","Налаштування будуть додані пізніше.");else if(b.textContent.includes("Контакти"))showInfo("Контакти","Контакти з’являться після підключення Telegram.");});
renderChats();
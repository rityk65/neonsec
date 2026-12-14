const $ = id => document.getElementById(id);
const toast = (msg="Copied") => { const t=$("toast"); t.textContent=msg; t.classList.add("show"); setTimeout(()=>t.classList.remove("show"),1700); };
const esc = s => String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function copyText(text){try{await navigator.clipboard.writeText(text);toast("Copied to clipboard");}catch{toast("Clipboard indisponible");}}
function setResult(id,html){$(id).innerHTML=html;}
$("ipBtn").addEventListener("click",async()=>{
 const q=$("ipInput").value.trim(); const url=q?`https://ipwho.is/${encodeURIComponent(q)}`:"https://ipwho.is/";
 setResult("ipResult","<span class='warn'>Requête en cours…</span>");
 try{const r=await fetch(url);const d=await r.json();if(!d.success)throw Error(d.message||"IP invalide");
 setResult("ipResult",`<b>IP</b> ${esc(d.ip)}\n<b>Type</b> ${esc(d.type||"—")}\n<b>Ville</b> ${esc(d.city||"—")}\n<b>Région</b> ${esc(d.region||"—")}\n<b>Pays</b> ${esc(d.country||"—")} ${esc(d.flag?.emoji||"")}\n<b>ISP</b> ${esc(d.connection?.isp||"—")}\n<b>Organisation</b> ${esc(d.connection?.org||"—")}\n<span class='hint'>Localisation approximative basée sur des données IP, pas une adresse précise.</span>`);
 }catch(e){setResult("ipResult",`<span class='warn'>Lookup impossible : ${esc(e.message)}. Vérifie l'IP ou réessaie.</span>`);}
});
$("dnsBtn").addEventListener("click",async()=>{
 const name=$("dnsInput").value.trim().replace(/^https?:\/\//,"").split("/")[0], type=$("dnsType").value;
 if(!name){setResult("dnsResult","<span class='warn'>Entre un domaine valide.</span>");return;}
 setResult("dnsResult","<span class='warn'>Résolution DNS…</span>");
 try{const r=await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,{headers:{accept:"application/dns-json"}});const d=await r.json();
 const answers=d.Answer||[];if(!answers.length){setResult("dnsResult",`Aucun enregistrement ${type} retourné. Status DNS : ${d.Status}`);return;}
 setResult("dnsResult",answers.map(a=>`<b>${esc(a.name)}</b> ${esc(a.data)} <span class='hint'>TTL ${a.TTL}s</span>`).join("\n"));
 }catch(e){setResult("dnsResult",`<span class='warn'>Échec DNS : ${esc(e.message)}</span>`);}
});
const ports={20:["FTP data","Transfert FTP non chiffré"],21:["FTP control","Administration FTP, préférer SFTP/FTPS"],22:["SSH","Accès distant sécurisé"],23:["Telnet","Accès distant non chiffré — à éviter"],25:["SMTP","Relais de courrier"],53:["DNS","Résolution de noms"],80:["HTTP","Web non chiffré"],110:["POP3","Réception mail non chiffrée"],143:["IMAP","Réception mail"],443:["HTTPS","Web chiffré TLS"],445:["SMB","Partage Windows — exposer avec prudence"],465:["SMTPS","SMTP sur TLS"],587:["SMTP submission","Envoi mail"],993:["IMAPS","IMAP sur TLS"],995:["POP3S","POP3 sur TLS"],1433:["Microsoft SQL Server","Base de données — ne pas exposer publiquement"],3306:["MySQL","Base de données — restreindre l'accès"],3389:["RDP","Bureau à distance — protéger fortement"],5432:["PostgreSQL","Base de données — restreindre l'accès"],5900:["VNC","Contrôle distant — protéger fortement"],6379:["Redis","Cache/base de données — ne pas exposer publiquement"],8080:["HTTP alternate","Serveur web / proxy"],8443:["HTTPS alternate","Serveur web chiffré"]};
$("portBtn").addEventListener("click",()=>{const p=Number($("portInput").value);if(!Number.isInteger(p)||p<1||p>65535){setResult("portResult","<span class='warn'>Entre un port entre 1 et 65535.</span>");return;}const v=ports[p];setResult("portResult",v?`<b>PORT ${p}</b> · <span class='good'>${esc(v[0])}</span>\n${esc(v[1])}`:`<b>PORT ${p}</b>\nAucune correspondance dans la mini-base intégrée. Le service dépend de la configuration.`);});
$("urlBtn").addEventListener("click",()=>{try{let raw=$("urlInput").value.trim();if(!/^https?:\/\//i.test(raw))raw="https://"+raw;const u=new URL(raw);const host=u.hostname;const ipLike=/^(\d{1,3}\.){3}\d{1,3}$/.test(host);const suspicious=u.username||u.password||host.includes("xn--")||ipLike||u.protocol!=="https:";setResult("urlResult",`<b>HOST</b> ${esc(host)}\n<b>PROTOCOLE</b> ${esc(u.protocol)}\n<b>PORT</b> ${esc(u.port||"par défaut")}\n<b>CHEMIN</b> ${esc(u.pathname||"/")}\n<b>PARAMÈTRES</b> ${u.searchParams.size}\n<b>FRAGMENT</b> ${esc(u.hash||"aucun")}\n<b>INDICATEURS</b> <span class='${suspicious?"warn":"good"}'>${suspicious?"À examiner":"Aucun indicateur évident"}</span>\n<span class='hint'>Analyse syntaxique uniquement : ce résultat ne certifie pas qu'une URL est sûre.</span>`);}catch{setResult("urlResult","<span class='warn'>URL invalide.</span>");}});
$("hashBtn").addEventListener("click",async()=>{const text=$("hashInput").value;if(!text){setResult("hashResult","<span class='warn'>Saisis un texte.</span>");return;}try{const buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(text));const hash=[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");$("hashResult").textContent=hash;}catch{setResult("hashResult","<span class='warn'>Web Crypto nécessite un contexte sécurisé (HTTPS ou localhost).</span>");}});
$("copyHash").addEventListener("click",()=>copyText($("hashResult").textContent));
const chars="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-_?";
function generatePassword(){const len=Number($("passLength").value);const bytes=new Uint32Array(len);crypto.getRandomValues(bytes);$("passwordOutput").textContent=[...bytes].map(x=>chars[x%chars.length]).join("");}
$("passLength").addEventListener("input",e=>$("lengthValue").textContent=e.target.value);
$("genPass").addEventListener("click",generatePassword);$("copyPass").addEventListener("click",()=>copyText($("passwordOutput").textContent));generatePassword();
function updateScore(){const checks=[...document.querySelectorAll("#checklist input")];const done=checks.filter(x=>x.checked).length;const pct=Math.round(done/checks.length*100);$("score").textContent=pct+"%";$("progressBar").style.width=pct+"%";}
document.querySelectorAll("#checklist input").forEach(c=>c.addEventListener("change",updateScore));
document.querySelectorAll(".nav-link").forEach(a=>a.addEventListener("click",()=>{document.querySelectorAll(".nav-link").forEach(n=>n.classList.remove("active"));a.classList.add("active");}));

// Passive public-domain recon helpers
function cleanDomain(v){return v.trim().replace(/^https?:\/\//i,"").split("/")[0].replace(/:\d+$/,"").toLowerCase();}
$("rdapBtn").addEventListener("click",async()=>{const d=cleanDomain($("rdapInput").value);if(!d){setResult("rdapResult","<span class='warn'>Entre un domaine.</span>");return;}setResult("rdapResult","<span class='warn'>RDAP lookup…</span>");try{const r=await fetch("https://rdap.org/domain/"+encodeURIComponent(d));if(!r.ok)throw Error("Domaine non trouvé ou service indisponible");const x=await r.json();const events=(x.events||[]).map(e=>`${e.eventAction}: ${e.eventDate}`).join("\n")||"Non communiqué";const ns=(x.nameservers||[]).map(n=>n.ldhName).join(", ")||"Non communiqué";setResult("rdapResult",`<b>DOMAIN</b> ${esc(x.ldhName||d)}\n<b>STATUS</b> ${esc((x.status||[]).join(", ")||"—")}\n<b>REGISTERED / UPDATED</b>\n${esc(events)}\n<b>NAMESERVERS</b> ${esc(ns)}`);}catch(e){setResult("rdapResult",`<span class='warn'>RDAP indisponible : ${esc(e.message)}</span>`);}});
$("subBtn").addEventListener("click",async()=>{const d=cleanDomain($("subInput").value);if(!d||!d.includes(".")){setResult("subResult","<span class='warn'>Entre un domaine valide.</span>");return;}setResult("subResult","<span class='warn'>Consultation des journaux de certificats…</span>");try{const r=await fetch("https://crt.sh/?q=%25."+encodeURIComponent(d)+"&output=json");if(!r.ok)throw Error("Service indisponible");const rows=await r.json();const names=[...new Set(rows.flatMap(x=>(x.name_value||"").split("\n")).map(x=>x.replace(/^\*\./,"").trim().toLowerCase()).filter(x=>x===d||x.endsWith("."+d)))].slice(0,80);setResult("subResult",names.length?`<b>${names.length} noms uniques (max. 80 affichés)</b>\n${names.map(esc).join("\n")}`:"Aucun sous-domaine retourné.");}catch(e){setResult("subResult",`<span class='warn'>Recherche impossible : ${esc(e.message)}</span>`);}});
$("headersBtn").addEventListener("click",async()=>{let u=$("headersInput").value.trim();if(!u)return setResult("headersResult","<span class='warn'>Entre une URL.</span>");if(!/^https?:\/\//i.test(u))u="https://"+u;try{const parsed=new URL(u);if(parsed.protocol!=="https:"&&parsed.protocol!=="http:")throw Error("Protocole invalide");setResult("headersResult","<span class='warn'>Requête HEAD en cours…</span>");const r=await fetch(parsed.href,{method:"HEAD",mode:"cors",cache:"no-store"});const names=["strict-transport-security","content-security-policy","x-content-type-options","referrer-policy","permissions-policy","x-frame-options"];const lines=names.map(n=>`<b>${n}</b> ${esc(r.headers.get(n)||"Non visible / absent")}`);setResult("headersResult",`<b>HTTP ${r.status}</b>\n${lines.join("\n")}\n<span class='hint'>Seuls les headers exposés au navigateur sont visibles. CORS peut bloquer ou masquer des données.</span>`);}catch(e){setResult("headersResult",`<span class='warn'>Impossible de lire les headers : ${esc(e.message)}. Utilise Security Headers dans les liens ci-dessus.</span>`);}});
function hexToBytes(hex){if(!/^[0-9a-fA-F]{64}$/.test(hex))throw Error("La clé doit contenir exactement 64 caractères hexadécimaux.");return new Uint8Array(hex.match(/.{2}/g).map(b=>parseInt(b,16)));}
function bytesToHex(bytes){return [...bytes].map(b=>b.toString(16).padStart(2,"0")).join("");}
function b64(bytes){let s="";bytes.forEach(b=>s+=String.fromCharCode(b));return btoa(s);}
function unb64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
$("newAesKey").addEventListener("click",()=>{const b=new Uint8Array(32);crypto.getRandomValues(b);$("aesKey").value=bytesToHex(b);toast("New 256-bit key generated");});
$("copyAesKey").addEventListener("click",()=>copyText($("aesKey").value));
$("encryptBtn").addEventListener("click",async()=>{try{const keyBytes=hexToBytes($("aesKey").value.trim());const key=await crypto.subtle.importKey("raw",keyBytes,{name:"AES-GCM"},false,["encrypt"]);const iv=crypto.getRandomValues(new Uint8Array(12));const data=new TextEncoder().encode($("aesPlain").value);const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,data);$("aesResult").textContent="NEONSEC1."+b64(iv)+"."+b64(new Uint8Array(encrypted));}catch(e){setResult("aesResult",`<span class='warn'>Erreur : ${esc(e.message)}</span>`);}});
$("decryptBtn").addEventListener("click",async()=>{try{const keyBytes=hexToBytes($("aesKey").value.trim());const parts=$("aesResult").textContent.trim().split(".");if(parts.length!==3||parts[0]!=="NEONSEC1")throw Error("Format attendu : NEONSEC1.iv.ciphertext");const key=await crypto.subtle.importKey("raw",keyBytes,{name:"AES-GCM"},false,["decrypt"]);const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(parts[1])},key,unb64(parts[2]));$("aesPlain").value=new TextDecoder().decode(plain);toast("Decryption successful");}catch(e){setResult("aesResult",`<span class='warn'>Déchiffrement impossible : clé incorrecte ou données altérées. (${esc(e.message)})</span>`);}});
$("copyAesResult").addEventListener("click",()=>copyText($("aesResult").textContent));
$("terminalForm").addEventListener("submit",e=>{e.preventDefault();const cmd=$("terminalInput").value.trim().toLowerCase();if(!cmd)return;const out=$("terminalOut");const p=document.createElement("p");p.innerHTML=`<span style="color:#5ce8e0">› ${esc(cmd)}</span>`;out.appendChild(p);const answers={help:"Commandes démo : help, status, tools, clear. Console simulée — aucune commande système n'est exécutée.",status:"SESSION: LOCAL / MODE: CLIENT / CRYPTO: AES-256-GCM AVAILABLE",tools:"IP lookup · DNS lookup · RDAP · CT subdomains · URL inspector · SHA-256 · Password generator · OPSEC"};if(cmd==="clear"){out.innerHTML="";}else{const q=document.createElement("p");q.textContent=answers[cmd]||"Commande inconnue. Tape help.";out.appendChild(q);}out.scrollTop=out.scrollHeight;$("terminalInput").value="";});

// Local URL and file triage. This is heuristic analysis, not an antivirus verdict.
const riskyExts=["exe","dll","scr","bat","cmd","com","msi","ps1","vbs","js","jse","wsf","hta","jar","apk","app","dmg","sh","php","html","htm","svg","iso","lnk"];
const doubleExtPattern=/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.(exe|dll|scr|bat|cmd|js|vbs|ps1|hta|lnk)$/i;
function urlRisk(raw){
 const issues=[];let u;
 try{u=new URL(/^https?:\/\//i.test(raw)?raw:"https://"+raw);}catch{return {error:"Adresse invalide."};}
 if(!["http:","https:"].includes(u.protocol))issues.push("Protocole non web ou inhabituel.");
 if(u.protocol==="http:")issues.push("Connexion HTTP non chiffrée (pas de HTTPS).");
 if(u.username||u.password)issues.push("Identifiants intégrés dans l'URL : technique parfois utilisée pour tromper.");
 if(u.hostname.startsWith("xn--")||u.hostname.split(".").some(x=>x.startsWith("xn--")))issues.push("Nom de domaine internationalisé (Punycode) : vérifie les caractères.");
 if(/^(\d{1,3}\.){3}\d{1,3}$/.test(u.hostname)||u.hostname.startsWith("["))issues.push("L'adresse utilise une IP directe plutôt qu'un nom de domaine.");
 if(u.hostname.length>60)issues.push("Nom d'hôte particulièrement long.");
 if(doubleExtPattern.test(u.pathname))issues.push("Nom de fichier avec double extension potentiellement trompeuse.");
 if(u.hostname.split(".").some(x=>x.length>25))issues.push("Sous-domaine très long : vérifie le domaine réel.");
 if(u.href.length>200)issues.push("URL très longue : examine les paramètres avant de continuer.");
 if(/(login|verify|secure|account|wallet|password|update)/i.test(u.hostname) && /\\d{2,}/.test(u.hostname))issues.push("Mélange de mots sensibles et de chiffres dans le domaine : vérification recommandée.");
 return {u,issues};
}
$("safeUrlBtn").addEventListener("click",()=>{
 const raw=$("safeUrlInput").value.trim();if(!raw){setResult("safeUrlResult","<span class='warn'>Colle une URL à vérifier.</span>");return;}
 const x=urlRisk(raw);if(x.error){setResult("safeUrlResult",`<span class='warn'>${esc(x.error)}</span>`);return;}
 const host=x.u.hostname;
 $("vtUrlLink").href="https://www.virustotal.com/gui/home/url";
 $("gSafeLink").href="https://transparencyreport.google.com/safe-browsing/search";
 const flags=x.issues.length;
 const badge=flags?`<span class='verdict warn'>${flags} SIGNAL(S) À EXAMINER</span>`:`<span class='verdict info'>AUCUN SIGNAL ÉVIDENT</span>`;
 setResult("safeUrlResult",`${badge}\n<b>DOMAINE</b> ${esc(host)}\n<b>PROTOCOLE</b> ${esc(x.u.protocol)}\n<b>PORT</b> ${esc(x.u.port||"par défaut")}\n<b>PARAMÈTRES</b> ${x.u.searchParams.size}\n${flags?x.issues.map((s,i)=>`${i+1}. ${esc(s)}`).join("\n"):"Aucun indicateur structurel simple détecté."}\n<span class='hint'>Ce résultat n'est PAS un verdict de sécurité. Un lien de phishing peut sembler normal et un site légitime peut déclencher un avertissement.</span>`);
});
function fileExt(name){return (name.split(".").pop()||"").toLowerCase();}
function sniffFile(bytes){
 const b=[...bytes.slice(0,16)].map(x=>x.toString(16).padStart(2,"0")).join("");
 if(b.startsWith("4d5a"))return "Windows executable (MZ/PE)";
 if(b.startsWith("7f454c46"))return "ELF executable";
 if(b.startsWith("d0cf11e0a1b11ae1"))return "OLE compound document (Office ancien / conteneur)";
 if(b.startsWith("504b0304"))return "ZIP container (Office récent, archive ou autre)";
 if(b.startsWith("25504446"))return "PDF";
 if(b.startsWith("89504e470d0a1a0a"))return "PNG image";
 if(b.startsWith("ffd8ff"))return "JPEG image";
 if(b.startsWith("47494638"))return "GIF image";
 if(b.startsWith("1f8b"))return "GZIP archive";
 if(b.startsWith("52617221"))return "RAR archive";
 if(b.startsWith("377abcaf271c"))return "7-Zip archive";
 return "Type non reconnu par signature simple";
}
$("safeFileInput").addEventListener("change",async e=>{
 const f=e.target.files?.[0];if(!f)return;
 setResult("safeFileResult","<span class='warn'>Analyse locale en cours…</span>");
 const ext=fileExt(f.name);const issues=[];
 if(riskyExts.includes(ext))issues.push(`Extension à risque ou active : .${ext}`);
 if(doubleExtPattern.test(f.name))issues.push("Double extension trompeuse détectée.");
 if(f.size>100*1024*1024)issues.push("Fichier volumineux (>100 Mo) : prudence avec les outils d'analyse en ligne.");
 if(!f.size)issues.push("Fichier vide.");
 try{
  const head=new Uint8Array(await f.slice(0,32).arrayBuffer());
  const signature=sniffFile(head);
  const bytes=await f.arrayBuffer();
  const digest=await crypto.subtle.digest("SHA-256",bytes);
  const hash=[...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join("");
  if(ext==="pdf"&&!signature.startsWith("PDF"))issues.push("L'extension PDF ne correspond pas à la signature détectée.");
  if(["png","jpg","jpeg","gif"].includes(ext)&&!/(PNG|JPEG|GIF)/.test(signature))issues.push("L'extension image ne correspond pas à la signature détectée.");
  if(["exe","dll","scr","com"].includes(ext)&&!signature.includes("executable"))issues.push("Extension exécutable mais signature attendue non détectée.");
  const badge=issues.length?`<span class='verdict warn'>${issues.length} ALERTE(S)</span>`:`<span class='verdict info'>AUCUN INDICATEUR SIMPLE</span>`;
  setResult("safeFileResult",`${badge}\n<b>NOM</b> ${esc(f.name)}\n<b>TAILLE</b> ${(f.size/1024).toFixed(1)} KB\n<b>TYPE DÉCLARÉ</b> ${esc(f.type||"inconnu")}\n<b>SIGNATURE</b> ${esc(signature)}\n<b>SHA-256</b> ${hash}\n${issues.length?issues.map((s,i)=>`${i+1}. ${esc(s)}`).join("\n"):"Aucune incohérence simple détectée."}\n<span class='hint'>Hash calculé localement. Un fichier malveillant peut avoir une signature normale. Aucun contenu n'a été exécuté ou téléversé.</span>`);
 }catch(err){setResult("safeFileResult",`<span class='warn'>Analyse impossible : ${esc(err.message)}. Web Crypto nécessite HTTPS ou localhost.</span>`);}
});

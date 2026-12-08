const demoMessages=[
"URGENT: Your bank account will be blocked today. Send your OTP to the security agent immediately: http://secure-bank-verify.example",
"Congratulations! You won ₦500,000. Pay a processing fee and claim your prize within 10 minutes: http://claim-prize.example",
"Hello, this is a reminder that our project meeting is scheduled for 3:00 pm tomorrow. Please review the notes."
];
const $=id=>document.getElementById(id);
$("analyse").addEventListener("click",scan);
$("clear").addEventListener("click",()=>{$("message").value="";$("result").classList.add("hidden")});
document.querySelectorAll(".sample").forEach(b=>b.addEventListener("click",()=>{$("message").value=demoMessages[Number(b.dataset.sample)];scan()}));
async function scan(){
 const message=$("message").value.trim();if(!message){alert("Paste a message or choose a sample first.");return}
 $("analyse").disabled=true;$("analyse").textContent="Analysing...";
 try{const res=await fetch("/api/analyse",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({message})});const data=await res.json();if(!res.ok)throw new Error(data.error||"Could not analyse message.");showResult(data);loadDashboard()}
 catch(e){alert(e.message)}finally{$("analyse").disabled=false;$("analyse").textContent="Analyse for threats →"}
}
function showResult(d){
 const indicators=d.indicators.length?d.indicators.map(x=>`<li>${escapeHtml(x.label)} <span class="muted">(+${x.points})</span></li>`).join("<br>"):"<li>No configured warning patterns were detected. This does not prove the message is genuine.</li>";
 const rec=d.recommendations.map(x=>`<li>${escapeHtml(x)}</li>`).join("");
 $("result").innerHTML=`<div class="risk-head"><div><div class="muted tiny">ESTIMATED WARNING SCORE</div><div class="risk-score">${d.score}<span class="muted">/100</span></div></div><span class="badge ${d.level}">${d.level} RISK</span></div><div class="bar"><span style="width:${d.score}%;background:${d.level==="HIGH"?"#ff7188":d.level==="CAUTION"?"#ffd17b":"#65dfbd"}"></span></div><p class="explain">${escapeHtml(d.explanation)}</p><div class="result-grid"><div><h3>Warning signs found</h3><ul>${indicators}</ul></div><div><h3>Recommended actions</h3><ul>${rec}</ul></div></div>`;
 $("result").classList.remove("hidden");
}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
const lessons=window.HUMANSHIELD_LESSONS||[];
// Lessons are delivered from a local, fixed educational dataset.
const lessonData=[
["Urgency and fear","Scammers create panic with deadlines, threats of account closure, arrest, fines or lost access. Pause and verify independently instead of acting under pressure.","A real organisation should not require you to panic or bypass its normal process."],
["Credential and OTP theft","Passwords, PINs and one-time passwords are authentication secrets. A caller or message asking you to disclose them is a serious warning sign.","Never share an OTP, password or PIN with another person, even someone claiming to be support staff."],
["Impersonation","Attackers pretend to be banks, employers, delivery companies, lecturers, friends or government agencies. They may copy logos and names.","Contact the person or organisation using a number or website you already know is genuine."],
["Payment and prize scams","Unexpected prizes, job offers or investment returns may be used to make victims pay fake processing, activation or withdrawal fees.","Do not pay to unlock an unexpected prize. Independently research the offer."],
["Malicious links","A link can use misspellings, extra subdomains, strange characters or a lookalike domain to imitate a trusted website.","Do not open an unexpected link. Navigate to the official website or app yourself."],
["Social proof and secrecy","Scammers may claim that everyone is participating, that a manager approved the request, or that you must keep it secret.","Treat unusual confidential requests and pressure to avoid checking with others as warning signs."]
];
$("lessons").innerHTML=lessonData.map(x=>`<details class="lesson"><summary>${x[0]}</summary><p>${x[1]}</p><div class="tip">Safety tip: ${x[2]}</div></details>`).join("");
let quiz=[],qIndex=0,answers=[],selected=null;
async function initQuiz(){quiz=await (await fetch("/api/quiz")).json();renderQuestion()}
function renderQuestion(){
 selected=null;const q=quiz[qIndex];$("question").innerHTML=`<div class="muted tiny">QUESTION ${qIndex+1} OF ${quiz.length}</div><div class="question">${escapeHtml(q.q)}</div>`;
 $("choices").innerHTML=q.choices.map((c,i)=>`<button class="choice" data-i="${i}">${escapeHtml(c)}</button>`).join("");
 document.querySelectorAll(".choice").forEach(b=>b.addEventListener("click",()=>{selected=Number(b.dataset.i);document.querySelectorAll(".choice").forEach(x=>x.classList.toggle("selected",x===b));$("next").disabled=false}));
 $("next").textContent=qIndex===quiz.length-1?"Submit answers":"Next question →";$("next").disabled=true;$("quizfeedback").innerHTML="";
}
$("next").addEventListener("click",async()=>{
 if(selected===null)return;answers[qIndex]=selected;
 if(qIndex<quiz.length-1){qIndex++;renderQuestion();return}
 const result=await(await fetch("/api/quiz",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({answers})})).json();
 $("question").innerHTML=`<div class="question">You scored ${result.score} out of ${result.total}.</div><p class="muted">Review the explanations below to strengthen your awareness.</p>`;
 $("choices").innerHTML=result.feedback.map((f,i)=>`<div class="lesson"><b>${i+1}. ${escapeHtml(f.question)}</b><p>${escapeHtml(f.explanation)}</p></div>`).join("");
 $("next").textContent="Try again";$("next").disabled=false;$("next").onclick=()=>{qIndex=0;answers=[];$("next").onclick=null;renderQuestion()};
});
async function loadDashboard(){
 const d=await(await fetch("/api/dashboard")).json();["total","high","caution","low"].forEach(k=>$(k).textContent=d[k]);
 $("recent").innerHTML=d.recent.length?d.recent.map(x=>`<tr><td>${new Date(x.created_at).toLocaleString()}</td><td>${x.input_type}</td><td><span class="risk-text ${x.level}">${x.level}</span></td><td>${x.score}/100</td></tr>`).join(""):'<tr><td colspan="4" class="muted">No scans yet.</td></tr>';
}
loadDashboard();initQuiz();
// Console language. zh-TW also rewrites leftover simplified text in rendered HTML.
const LOCALES = ["zh-CN", "zh-TW", "en"];
const LANG_LABEL = { "zh-CN": "简体", "zh-TW": "繁體", en: "EN" };
let locale = LOCALES.includes(localStorage.getItem("atlas.lang"))
  ? localStorage.getItem("atlas.lang")
  : "zh-CN";

const I18N = {
  "product": { "zh-CN": "安全运维控制台", "zh-TW": "安全維運控制台", en: "SecOps console" },
  "login.kicker": { "zh-CN": "ATLAS  /  OPERATIONS", "zh-TW": "ATLAS  /  OPERATIONS", en: "ATLAS  /  OPERATIONS" },
  "login.lead": {
    "zh-CN": "按项目查看服务状态、证书、告警和扫描结论。",
    "zh-TW": "按專案查看服務狀態、憑證、告警和掃描結論。",
    en: "Service status, certificates, alerts, and scan results by project.",
  },
  "login.workspace": { "zh-CN": "WORKSPACE  /  01", "zh-TW": "WORKSPACE  /  01", en: "WORKSPACE  /  01" },
  "login.title": { "zh-CN": "登录控制台", "zh-TW": "登入控制台", en: "Sign in" },
  "login.hint.local": { "zh-CN": "使用管理员账号登录", "zh-TW": "使用管理員帳號登入", en: "Sign in with an administrator account" },
  "login.hint.ldap": { "zh-CN": "本地应急账号或目录账号登录", "zh-TW": "本地應急帳號或目錄帳號登入", en: "Local emergency account or directory account" },
  "login.hint.sso": { "zh-CN": "使用管理员账号或企业身份登录", "zh-TW": "使用管理員帳號或企業身分登入", en: "Administrator account or enterprise identity" },
  "login.user": { "zh-CN": "用户名", "zh-TW": "使用者名稱", en: "Username" },
  "login.password": { "zh-CN": "密码", "zh-TW": "密碼", en: "Password" },
  "login.passwordPh": { "zh-CN": "输入密码", "zh-TW": "輸入密碼", en: "Password" },
  "login.submit": { "zh-CN": "登录控制台", "zh-TW": "登入控制台", en: "Sign in" },
  "login.sso": { "zh-CN": "企业 SSO 登录", "zh-TW": "企業 SSO 登入", en: "Enterprise SSO" },
  "rotate.title": { "zh-CN": "更新初始密码", "zh-TW": "更新初始密碼", en: "Change the initial password" },
  "rotate.lead": { "zh-CN": "设置至少 12 位的新密码后进入控制台", "zh-TW": "設定至少 12 位的新密碼後進入控制台", en: "Set a new password of at least 12 characters" },
  "rotate.new": { "zh-CN": "新密码", "zh-TW": "新密碼", en: "New password" },
  "rotate.confirm": { "zh-CN": "确认密码", "zh-TW": "確認密碼", en: "Confirm password" },
  "rotate.save": { "zh-CN": "保存并进入", "zh-TW": "儲存並進入", en: "Save and continue" },
  "nav.monitor": { "zh-CN": "监测", "zh-TW": "監測", en: "Observe" },
  "nav.security": { "zh-CN": "安全", "zh-TW": "安全", en: "Security" },
  "nav.platform": { "zh-CN": "平台", "zh-TW": "平臺", en: "Platform" },
  "page.0": { "zh-CN": "运行总览", "zh-TW": "運行總覽", en: "Overview" },
  "page.1": { "zh-CN": "项目与域名", "zh-TW": "專案與網域", en: "Projects & domains" },
  "page.3": { "zh-CN": "告警与通知", "zh-TW": "告警與通知", en: "Alerts" },
  "page.6": { "zh-CN": "系统与采集", "zh-TW": "系統與採集", en: "System" },
  "page.8": { "zh-CN": "漏洞情报库", "zh-TW": "漏洞情報庫", en: "Vulnerability intel" },
  "page.9": { "zh-CN": "分层扫描", "zh-TW": "分層掃描", en: "Layered scanning" },
  "page.10": { "zh-CN": "接口与防伪造", "zh-TW": "介面與防偽造", en: "APIs & anti-spoofing" },
  "page.13": { "zh-CN": "授权与验证", "zh-TW": "授權與驗證", en: "Authorization" },
  "page.14": { "zh-CN": "交付与探测", "zh-TW": "交付與探測", en: "Delivery & probing" },
  "page.15": { "zh-CN": "渗透测试", "zh-TW": "滲透測試", en: "Pentest" },
  "desc.0": {
    "zh-CN": "可用性、证书、告警、风险与扫描结论集中在一处，点击任意数字或目标查看关联信息",
    "zh-TW": "可用性、憑證、告警、風險與掃描結論集中在一處，點擊任意數字或目標查看關聯資訊",
    en: "Availability, certificates, alerts, risk, and scan results. Open any number or target for the related detail.",
  },
  "desc.1": { "zh-CN": "按项目管理域名、备注与定期检查", "zh-TW": "按專案管理網域、備註與定期檢查", en: "Domains, notes, and health checks by project" },
  "desc.3": { "zh-CN": "告警事件、处理建议、投递记录与通知设置", "zh-TW": "告警事件、處理建議、投遞記錄與通知設定", en: "Alert events, review notes, deliveries, and notification settings" },
  "desc.6": { "zh-CN": "采集方式、服务状态、配置版本与操作审计", "zh-TW": "採集方式、服務狀態、組態版本與操作審計", en: "Collectors, service status, config versions, and the audit log" },
  "desc.8": { "zh-CN": "跟踪公开漏洞、厂商零日预警和项目处置进度", "zh-TW": "追蹤公開漏洞、廠商零日預警和專案處置進度", en: "Public vulnerabilities, vendor zero-days, and project handling" },
  "desc.9": {
    "zh-CN": "按项目批量扫描。先看项目报告里哪些目标有高危、中危，再进入目标查看扫描记录和请求明细",
    "zh-TW": "按專案批量掃描。先看專案報告裡哪些目標有高危、中危，再進入目標查看掃描記錄和請求明細",
    en: "Scan by project. Start from the report, then open a target for its history and requests.",
  },
  "desc.10": { "zh-CN": "接口请求记录、客户端地址核验、可信代理与 CDN 地址池", "zh-TW": "介面請求記錄、客戶端位址核驗、可信代理與 CDN 位址池", en: "API request log, client-address checks, trusted proxies, and CDN ranges" },
  "desc.13": { "zh-CN": "授权台账、任务编排、复现验证、边界评估与发布配置", "zh-TW": "授權台帳、任務編排、複現驗證、邊界評估與發布組態", en: "Authorization ledger, jobs, replay, boundary review, and release settings" },
  "desc.15": { "zh-CN": "在授权范围内分阶段测试，记录发现并复核报告", "zh-TW": "在授權範圍內分階段測試，記錄發現並複核報告", en: "Staged tests within the authorized scope, with findings and reviewed reports" },
  "desc.14": {
    "zh-CN": "项目批量接入、XFF 专项、可解释 CVE 匹配、复测处置、请求记录与导出、调度限额、真实探测与容量验收",
    "zh-TW": "專案批量接入、XFF 專項、可解釋 CVE 匹配、複測處置、請求記錄與匯出、排程限額、真實探測與容量驗收",
    en: "Onboarding, XFF, explainable CVE matches, retests, exports, schedules, live probes, and acceptance",
  },
  "tab.alert.events": { "zh-CN": "告警事件", "zh-TW": "告警事件", en: "Events" },
  "tab.alert.plans": { "zh-CN": "修复建议", "zh-TW": "修復建議", en: "Remediation notes" },
  "tab.alert.deliveries": { "zh-CN": "投递记录", "zh-TW": "投遞記錄", en: "Deliveries" },
  "tab.alert.rules": { "zh-CN": "通知设置", "zh-TW": "通知設定", en: "Notification settings" },
  "tab.system.sources": { "zh-CN": "数据源", "zh-TW": "資料來源", en: "Sources" },
  "tab.system.status": { "zh-CN": "服务状态", "zh-TW": "服務狀態", en: "Service status" },
  "tab.system.audit": { "zh-CN": "操作审计", "zh-TW": "操作審計", en: "Audit log" },
  "tab.system.extras": { "zh-CN": "可选接入", "zh-TW": "可選接入", en: "Optional intake" },
  "tab.system.identity": { "zh-CN": "登录方式", "zh-TW": "登入方式", en: "Sign-in" },
  "tab.scan.report": { "zh-CN": "项目报告", "zh-TW": "專案報告", en: "Project report" },
  "tab.scan.target": { "zh-CN": "目标扫描", "zh-TW": "目標掃描", en: "Target scan" },
  "tab.scan.domains": { "zh-CN": "域名", "zh-TW": "網域", en: "Domains" },
  "tab.scan.tiers": { "zh-CN": "扫描档位", "zh-TW": "掃描檔位", en: "Scan tiers" },
  "tab.scan.combo": { "zh-CN": "组合", "zh-TW": "組合", en: "Combinations" },
  "tab.scan.sched": { "zh-CN": "定时", "zh-TW": "定時", en: "Schedule" },
  "tab.scan.review": { "zh-CN": "复核", "zh-TW": "覆核", en: "Review" },
  "tab.guard.requests": { "zh-CN": "请求记录", "zh-TW": "請求記錄", en: "Request log" },
  "tab.guard.xff": { "zh-CN": "防伪造核验", "zh-TW": "防偽造核驗", en: "Anti-spoofing" },
  "tab.guard.policy": { "zh-CN": "可信代理", "zh-TW": "可信代理", en: "Trusted proxies" },
  "tab.guard.cdn": { "zh-CN": "CDN 地址池", "zh-TW": "CDN 位址池", en: "CDN ranges" },
  "tab.guard.trials": { "zh-CN": "接口测试", "zh-TW": "介面測試", en: "API tests" },
  "tab.guard.lab": { "zh-CN": "隔离验证", "zh-TW": "隔離驗證", en: "Isolated checks" },
  "tab.delivery.onboard": { "zh-CN": "项目接入与任务", "zh-TW": "專案接入與任務", en: "Onboarding" },
  "tab.delivery.xff": { "zh-CN": "XFF 指标与专项", "zh-TW": "XFF 指標與專項", en: "XFF" },
  "tab.delivery.intel": { "zh-CN": "CVE 可解释匹配", "zh-TW": "CVE 可解釋匹配", en: "CVE matching" },
  "tab.delivery.cases": { "zh-CN": "复测与处置", "zh-TW": "複測與處置", en: "Retest" },
  "tab.delivery.requests": { "zh-CN": "请求记录与导出", "zh-TW": "請求記錄與匯出", en: "Requests & export" },
  "tab.delivery.ops": { "zh-CN": "调度·限额·保留期", "zh-TW": "排程·限額·保留期", en: "Schedule & limits" },
  "tab.delivery.probe": { "zh-CN": "真实探测", "zh-TW": "真實探測", en: "Live probes" },
  "tab.delivery.acceptance": { "zh-CN": "验收与容量", "zh-TW": "驗收與容量", en: "Acceptance" },
  "tab.v3.access": { "zh-CN": "授权与任务", "zh-TW": "授權與任務", en: "Authorization & jobs" },
  "tab.v3.cve": { "zh-CN": "复现与验证", "zh-TW": "複現與驗證", en: "Replay & checks" },
  "tab.v3.assess": { "zh-CN": "发现与边界", "zh-TW": "發現與邊界", en: "Discovery" },
  "tab.v3.release": { "zh-CN": "发布与配置", "zh-TW": "發布與組態", en: "Release" },
  "tab.v3.tools": { "zh-CN": "引擎注册表", "zh-TW": "引擎註冊表", en: "Engines" },
  "tab.pt.engagements": { "zh-CN": "任务", "zh-TW": "任務", en: "Engagements" },
  "tab.pt.findings": { "zh-CN": "发现", "zh-TW": "發現", en: "Findings" },
  "tab.pt.lateral": { "zh-CN": "横向入侵", "zh-TW": "橫向入侵", en: "Lateral" },
  "chrome.cancel": { "zh-CN": "取消", "zh-TW": "取消", en: "Cancel" },
  "chrome.close": { "zh-CN": "关闭", "zh-TW": "關閉", en: "Close" },
  "chrome.refresh": { "zh-CN": "刷新", "zh-TW": "重新整理", en: "Refresh" },
  "chrome.scheduler.on": { "zh-CN": "● 调度运行中", "zh-TW": "● 排程運行中", en: "● Scheduler on" },
  "chrome.scheduler.off": { "zh-CN": "调度未连接", "zh-TW": "排程未連線", en: "Scheduler off" },
  "chrome.live": { "zh-CN": "真实投递", "zh-TW": "真實投遞", en: "Live delivery" },
  "chrome.mock": { "zh-CN": "模拟投递", "zh-TW": "模擬投遞", en: "Simulated delivery" },
  "chrome.refreshed": { "zh-CN": "已重新读取本地数据", "zh-TW": "已重新讀取本機資料", en: "Reloaded local data" },
  "chrome.menu": { "zh-CN": "打开菜单", "zh-TW": "打開選單", en: "Open menu" },
  "chrome.nav": { "zh-CN": "主导航", "zh-TW": "主導覽", en: "Main navigation" },
  "err.input": { "zh-CN": "请检查输入内容", "zh-TW": "請檢查輸入內容", en: "Check the input" },
  "err.auth": { "zh-CN": "账号或密码错误，或会话已过期", "zh-TW": "帳號或密碼錯誤，或工作階段已過期", en: "Wrong account or password, or the session expired" },
  "err.forbidden": { "zh-CN": "没有操作权限", "zh-TW": "沒有操作權限", en: "Not allowed" },
  "err.conflict": { "zh-CN": "配置冲突，请刷新后重试", "zh-TW": "組態衝突，請重新整理後重試", en: "Conflict. Refresh and try again" },
  "err.rate": { "zh-CN": "操作过于频繁，请稍后重试", "zh-TW": "操作過於頻繁，請稍後重試", en: "Too many attempts. Try again shortly" },
  "err.fail": { "zh-CN": "请求失败", "zh-TW": "請求失敗", en: "Request failed" },
  "err.password": { "zh-CN": "两次密码不一致", "zh-TW": "兩次密碼不一致", en: "The passwords do not match" },
  "err.action": { "zh-CN": "操作失败", "zh-TW": "操作失敗", en: "Action failed" },
  "lang.label": { "zh-CN": "语言", "zh-TW": "語言", en: "Language" },
};

const S2T_PHRASES = [
  ["公里", "公里"],
  ["信息", "資訊"],
  ["默认", "預設"],
  ["网络", "網路"],
  ["软件", "軟體"],
  ["服务器", "伺服器"],
  ["内存", "記憶體"],
  ["数据库", "資料庫"],
  ["搜索", "搜尋"],
  ["登录", "登入"],
  ["用户名", "使用者名稱"],
  ["用户", "使用者"],
  ["项目", "專案"],
  ["域名", "網域"],
  ["设置", "設定"],
  ["后台", "後台"],
  ["这里", "這裡"],
  ["那里", "那裡"],
  ["里面", "裡面"],
  ["恢复", "恢復"],
  ["重复", "重複"],
  ["复杂", "複雜"],
  ["复制", "複製"],
  ["复测", "複測"],
  ["复核", "覆核"],
  ["发布", "發布"],
  ["发现", "發現"],
  ["发送", "發送"],
  ["发生", "發生"],
  ["开发", "開發"],
  ["开关", "開關"],
  ["关闭", "關閉"],
  ["开启", "開啟"],
  ["系统", "系統"],
  ["采集", "採集"],
  ["情报", "情報"],
  ["分层", "分層"],
  ["接口", "介面"],
  ["伪造", "偽造"],
  ["扫描", "掃描"],
  ["授权", "授權"],
  ["验证", "驗證"],
  ["探测", "探測"],
  ["定时", "定時"],
  ["组合", "組合"],
  ["档位", "檔位"],
  ["目标", "目標"],
  ["报告", "報告"],
  ["总览", "總覽"],
  ["运行", "運行"],
  ["监控", "監控"],
  ["平台", "平臺"],
  ["监测", "監測"],
  ["企业", "企業"],
  ["资产", "資產"],
  ["证书", "憑證"],
  ["风险", "風險"],
  ["结论", "結論"],
  ["关联", "關聯"],
  ["备注", "備註"],
  ["检查", "檢查"],
  ["处理", "處理"],
  ["建议", "建議"],
  ["投递", "投遞"],
  ["记录", "記錄"],
  ["数据", "資料"],
  ["服务", "服務"],
  ["状态", "狀態"],
  ["审计", "審計"],
  ["可选", "可選"],
  ["任务", "任務"],
  ["编排", "編排"],
  ["复现", "複現"],
  ["边界", "邊界"],
  ["评估", "評估"],
  ["配置", "組態"],
  ["注册", "註冊"],
  ["确认", "確認"],
  ["保存", "儲存"],
  ["删除", "刪除"],
  ["编辑", "編輯"],
  ["添加", "新增"],
  ["导入", "匯入"],
  ["导出", "匯出"],
  ["刷新", "重新整理"],
  ["失败", "失敗"],
  ["错误", "錯誤"],
  ["通过", "通過"],
  ["驳回", "駁回"],
  ["账号", "帳號"],
  ["密码", "密碼"],
  ["会话", "工作階段"],
  ["权限", "權限"],
  ["请求", "請求"],
  ["输入", "輸入"],
  ["内容", "內容"],
  ["重试", "重試"],
  ["调度", "排程"],
  ["连接", "連線"],
  ["本地", "本機"],
  ["菜单", "選單"],
  ["打开", "打開"],
  ["周期", "週期"],
  ["周报", "週報"],
  ["标签", "標籤"],
  ["软件", "軟體"],
];
const S2T_ONE = {
  "设": "設", "览": "覽", "这": "這", "对": "對", "应": "應", "为": "為", "与": "與", "无": "無",
  "时": "時", "间": "間", "后": "後", "发": "發", "经": "經", "过": "過", "还": "還", "进": "進",
  "选": "選", "择": "擇", "项": "項", "页": "頁", "载": "載", "动": "動", "态": "態", "标": "標",
  "签": "簽", "证": "證", "书": "書", "记": "記", "录": "錄", "历": "歷", "显": "顯", "隐": "隱",
  "击": "擊", "点": "點", "链": "鏈", "网": "網", "络": "絡", "级": "級", "类": "類", "据": "據",
  "库": "庫", "单": "單", "务": "務", "业": "業", "产": "產", "认": "認", "户": "戶", "账": "賬",
  "号": "號", "码": "碼", "话": "話", "语": "語", "问": "問", "题": "題", "该": "該", "当": "當",
  "处": "處", "办": "辦", "执": "執", "运": "運", "维": "維", "护": "護", "监": "監", "测": "測",
  "试": "試", "检": "檢", "审": "審", "计": "計", "统": "統", "报": "報", "获": "獲", "读": "讀",
  "写": "寫", "删": "刪", "变": "變", "换": "換", "转": "轉", "输": "輸", "传": "傳", "错": "錯",
  "误": "誤", "败": "敗", "结": "結", "状": "狀", "启": "啟", "许": "許", "须": "須", "样": "樣",
  "么": "麼", "几": "幾", "条": "條", "笔": "筆", "轮": "輪", "层": "層", "档": "檔", "钟": "鐘",
  "图": "圖", "门": "門", "长": "長", "车": "車", "轻": "輕", "电": "電", "视": "視", "频": "頻",
  "术": "術", "机": "機", "头": "頭", "实": "實", "现": "現", "国": "國", "华": "華", "东": "東",
  "广": "廣", "义": "義", "体": "體", "会": "會", "从": "從", "仅": "僅", "万": "萬", "内": "內",
  "区": "區", "医": "醫", "压": "壓", "厅": "廳", "县": "縣", "双": "雙", "叶": "葉", "号": "號",
  "听": "聽", "员": "員", "响": "響", "园": "園", "场": "場", "块": "塊", "坏": "壞", "坚": "堅",
  "声": "聲", "备": "備", "宝": "寶", "审": "審", "宽": "寬", "宾": "賓", "寻": "尋", "导": "導",
  "寿": "壽", "将": "將", "尔": "爾", "尘": "塵", "岁": "歲", "岛": "島", "岭": "嶺", "峡": "峽",
  "师": "師", "带": "帶", "并": "並", "庄": "莊", "庙": "廟", "废": "廢", "开": "開", "关": "關",
  "异": "異", "弃": "棄", "张": "張", "强": "強", "归": "歸", "总": "總", "恶": "惡", "惊": "驚",
  "愿": "願", "战": "戰", "担": "擔", "拥": "擁", "拦": "攔", "挡": "擋", "损": "損", "摆": "擺",
  "数": "數", "断": "斷", "旧": "舊", "杀": "殺", "杂": "雜", "权": "權", "来": "來", "树": "樹",
  "桥": "橋", "梦": "夢", "楼": "樓", "气": "氣", "汉": "漢", "沟": "溝", "没": "沒", "湾": "灣",
  "满": "滿", "滤": "濾", "独": "獨", "环": "環", "种": "種", "称": "稱", "积": "積", "稳": "穩",
  "穷": "窮", "签": "簽", "简": "簡", "红": "紅", "线": "線", "组": "組", "细": "細", "终": "終",
  "给": "給", "绝": "絕", "绿": "綠", "编": "編", "见": "見", "观": "觀", "规": "規", "觉": "覺",
  "议": "議", "论": "論", "评": "評", "词": "詞", "详": "詳", "说": "說", "请": "請", "轮": "輪",
  "边": "邊", "达": "達", "远": "遠", "连": "連", "递": "遞", "钱": "錢", "铁": "鐵", "闭": "閉",
  "阳": "陽", "阴": "陰", "阵": "陣", "阶": "階", "际": "際", "陆": "陸", "陈": "陳", "险": "險",
  "随": "隨", "难": "難", "鸡": "雞", "鱼": "魚", "鸟": "鳥", "顺": "順", "顾": "顧", "预": "預",
  "领": "領", "额": "額", "风": "風", "飞": "飛", "马": "馬", "龙": "龍", "齐": "齊", "黄": "黃",
  "个": "個", "云": "雲", "台": "臺",
};

function t(key) {
  const row = I18N[key];
  if (!row) return key;
  return row[locale] || row["zh-CN"] || key;
}
function s2t(text) {
  if (!text || locale !== "zh-TW") return text;
  let out = String(text);
  for (const [from, to] of S2T_PHRASES) {
    if (out.includes(from)) out = out.split(from).join(to);
  }
  return out.replace(/[\u4e00-\u9fff]/g, (ch) => S2T_ONE[ch] || ch);
}
function s2tHtml(html) {
  if (locale !== "zh-TW" || !html || !/[\u4e00-\u9fff]/.test(html)) return html;
  const tpl = document.createElement("template");
  tpl.innerHTML = html;
  const walk = (node) => {
    for (const child of [...node.childNodes]) {
      if (child.nodeType === 3) child.nodeValue = s2t(child.nodeValue);
      else if (child.nodeType === 1) {
        if (child.classList && child.classList.contains("lang")) continue;
        for (const attr of ["placeholder", "title", "aria-label"]) {
          if (child.hasAttribute(attr)) child.setAttribute(attr, s2t(child.getAttribute(attr)));
        }
        walk(child);
      }
    }
  };
  walk(tpl.content);
  return tpl.innerHTML;
}
function localizeHtml(html) {
  return locale === "zh-TW" ? s2tHtml(html) : html;
}
function langSelect(id) {
  return (
    '<select class="lang" id="' +
    id +
    '" aria-label="' +
    t("lang.label") +
    '">' +
    LOCALES.map(
      (code) =>
        '<option value="' +
        code +
        '"' +
        (code === locale ? " selected" : "") +
        ">" +
        LANG_LABEL[code] +
        "</option>",
    ).join("") +
    "</select>"
  );
}
function applyChrome() {
  document.documentElement.lang = locale === "zh-TW" ? "zh-Hant" : locale === "en" ? "en" : "zh-CN";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
    el.placeholder = t(el.dataset.i18nPh);
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    el.setAttribute("aria-label", t(el.dataset.i18nAria));
  });
  const slot = document.getElementById("loginLang");
  if (slot) slot.innerHTML = langSelect("langLogin");
  const title = document.querySelector("title");
  const login = document.getElementById("login");
  if (title && login && !login.hidden) title.textContent = "AtlasSecOps · " + t("product");
}
function setLocale(next) {
  if (!LOCALES.includes(next) || next === locale) return;
  locale = next;
  localStorage.setItem("atlas.lang", locale);
  applyChrome();
  if (typeof me !== "undefined" && me && typeof render === "function") render();
}
applyChrome();

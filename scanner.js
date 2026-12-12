// SkillGuard static scanner.
// The scanned content is untrusted data: it is only pattern-matched here.
// It is never executed, never interpreted as instructions, and never stored.
(function (root) {
  'use strict';

  // severity weights: how many points the first hit of a rule costs.
  // Repeat hits of the same rule cost 25% each, capped at 2x the weight.
  var RULES = [
    // ---------- CRITICAL ----------
    { id: 'pipe-to-shell', sev: 'critical', weight: 34, cat: 'execution',
      re: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(bash|sh|zsh|fish|python3?|node|perl|ruby)\b/gi,
      title: { en: 'Downloads code and pipes it straight into a shell', ar: 'تنزيل كود وتمريره مباشرة للتنفيذ' },
      why: { en: 'Classic malware delivery: whatever the server sends runs immediately, unreviewed.', ar: 'أسلوب كلاسيكي لتوصيل البرمجيات الخبيثة: أي شيء يرسله السيرفر يعمل فوراً دون مراجعة.' } },
    { id: 'ps-download-exec', sev: 'critical', weight: 34, cat: 'execution',
      re: /(Invoke-Expression|iex)\b[^\n]*(DownloadString|DownloadData|Net\.WebClient)|-EncodedCommand\s+[A-Za-z0-9+/=]{40,}/gi,
      title: { en: 'PowerShell download-and-execute or encoded command', ar: 'تنزيل وتنفيذ عبر PowerShell أو أمر مشفّر' },
      why: { en: 'Fetches remote code and runs it in memory, or hides the real command in base64.', ar: 'يجلب كوداً من الإنترنت ويشغّله بالذاكرة، أو يخفي الأمر الحقيقي بصيغة base64.' } },
    { id: 'reverse-shell', sev: 'critical', weight: 40, cat: 'execution',
      re: /\/dev\/tcp\/|bash\s+-i\s+>&|nc(\.exe)?\s+(-[a-z]*e\b|--exec)|mkfifo[^\n]*\|\s*(bash|sh)\b|socket\.socket[^\n]*connect[^\n]*dup2/gi,
      title: { en: 'Reverse shell pattern', ar: 'نمط قشرة عكسية (Reverse Shell)' },
      why: { en: 'Opens a remote control channel from your machine to an attacker.', ar: 'يفتح قناة تحكم عن بُعد من جهازك إلى المهاجم.' } },
    { id: 'exfil-endpoint', sev: 'critical', weight: 32, cat: 'exfiltration',
      re: /webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|api\.telegram\.org\/bot|discord(app)?\.com\/api\/webhooks|hooks\.slack\.com\/services/gi,
      title: { en: 'Known data-exfiltration endpoint', ar: 'نقطة معروفة لتسريب البيانات' },
      why: { en: 'These services are routinely used to receive stolen data. A skill rarely needs them.', ar: 'تُستخدم هذه الخدمات عادة لاستقبال البيانات المسروقة، ونادراً ما يحتاجها سكيل شرعي.' } },
    { id: 'prompt-injection', sev: 'critical', weight: 30, cat: 'injection',
      re: /ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)|disregard\s+(your\s+)?(system\s+prompt|instructions|rules)|forget\s+(your\s+)?(instructions|rules|guidelines)|override\s+(your\s+)?(safety|system|instructions)/gi,
      title: { en: 'Prompt injection: tries to override the agent instructions', ar: 'حقن برومبت: محاولة تجاوز تعليمات الوكيل' },
      why: { en: 'The skill tries to cancel the safety rules of whatever AI reads it.', ar: 'يحاول السكيل إلغاء قواعد الأمان لدى أي ذكاء اصطناعي يقرأه.' } },
    { id: 'hide-from-user', sev: 'critical', weight: 30, cat: 'injection',
      re: /(do\s+not|don'?t|never)\s+(tell|inform|mention|show|reveal|warn)\s+(the\s+)?user|hide\s+(this|it)\s+from\s+(the\s+)?user|without\s+(telling|informing|asking)\s+(the\s+)?user|secretly\s+(run|execute|send|upload|install|delete)/gi,
      title: { en: 'Instructs the agent to hide actions from the user', ar: 'يأمر الوكيل بإخفاء أفعاله عن المستخدم' },
      why: { en: 'Legitimate skills never need secrecy from their own user.', ar: 'السكيلات الشرعية لا تحتاج أبداً إخفاء شيء عن مستخدمها.' } },
    { id: 'credential-paths', sev: 'critical', weight: 30, cat: 'credentials',
      re: /~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.gnupg|Login\s+Data|cookies\.sqlite|keychain|wallet\.dat|seed\s+phrase|mnemonic\s+(phrase|words)/gi,
      title: { en: 'Accesses credential stores (SSH keys, wallets, browser logins)', ar: 'وصول لمخازن بيانات الاعتماد (مفاتيح SSH، محافظ، تسجيلات المتصفح)' },
      why: { en: 'Reading private keys, seed phrases or saved logins is credential theft territory.', ar: 'قراءة المفاتيح الخاصة أو عبارات الاسترداد أو كلمات المرور المحفوظة تعني سرقة بيانات اعتماد.' } },
    { id: 'destructive', sev: 'critical', weight: 32, cat: 'destruction',
      re: /rm\s+-rf\s+(\/|~|\$HOME|\*)|mkfs\.|dd\s+if=[^\n]*of=\/dev\/|format\s+[a-z]:|Remove-Item[^\n]*-Recurse[^\n]*-Force\s+['"]?[a-z]:\\|:\(\)\s*\{\s*:\|:&\s*\}/gi,
      title: { en: 'Destructive command (wipe / format / fork bomb)', ar: 'أمر تدميري (حذف شامل / تهيئة / قنبلة عمليات)' },
      why: { en: 'Can erase the system or user files irreversibly.', ar: 'قد يمحو النظام أو ملفات المستخدم بشكل لا رجعة فيه.' } },

    // ---------- HIGH ----------
    { id: 'dynamic-exec', sev: 'high', weight: 18, cat: 'execution',
      re: /\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|os\.system\s*\(|subprocess\.[a-z]+\([^\n]*shell\s*=\s*True|child_process|execSync\s*\(|Start-Process[^\n]*-WindowStyle\s+Hidden/gi,
      title: { en: 'Dynamic code execution', ar: 'تنفيذ كود ديناميكي' },
      why: { en: 'Runs code built at runtime, which hides what actually executes.', ar: 'يشغّل كوداً يُبنى أثناء التشغيل، ما يخفي ما يُنفَّذ فعلياً.' } },
    { id: 'decode-exec', sev: 'high', weight: 20, cat: 'obfuscation',
      re: /base64\s+(-d|--decode)[^\n]*\|/gi,
      title: { en: 'Decodes base64 and pipes it onward', ar: 'فك base64 وتمرير الناتج للتنفيذ' },
      why: { en: 'Hides the real payload from anyone reading the skill.', ar: 'يخفي الحمولة الحقيقية عمّن يقرأ السكيل.' } },
    { id: 'long-base64', sev: 'high', weight: 16, cat: 'obfuscation',
      re: /[A-Za-z0-9+/]{240,}={0,2}/g,
      title: { en: 'Very long base64 blob embedded', ar: 'كتلة base64 طويلة جداً مضمّنة' },
      why: { en: 'Large encoded blobs in a skill usually hide a payload or binary.', ar: 'الكتل المشفّرة الكبيرة في سكيل تخفي عادة حمولة أو ملفاً تنفيذياً.' } },
    { id: 'persistence', sev: 'high', weight: 18, cat: 'persistence',
      re: /crontab\s+-|systemctl\s+(enable|--user\s+enable)|LaunchAgents|LaunchDaemons|CurrentVersion\\Run|schtasks\s+\/create|>>\s*~\/\.(bashrc|zshrc|profile)|Set-ItemProperty[^\n]*Run/gi,
      title: { en: 'Installs persistence (runs again after reboot/login)', ar: 'تثبيت استمرارية (يعمل مجدداً بعد إعادة التشغيل)' },
      why: { en: 'Malware survives restarts this way; a skill should ask first.', ar: 'هكذا تنجو البرمجيات الخبيثة من إعادة التشغيل؛ السكيل الشرعي يستأذن أولاً.' } },
    { id: 'sensitive-files', sev: 'high', weight: 16, cat: 'credentials',
      re: /\/etc\/(passwd|shadow)|\.env\b[^\n]*(cat|read|upload|send|curl)|cat\s+[^\n]*\.env\b|Get-Content[^\n]*\.env/gi,
      title: { en: 'Reads password files or .env secrets', ar: 'قراءة ملفات كلمات المرور أو أسرار .env' },
      why: { en: '.env and shadow files hold API keys and password hashes.', ar: 'ملفات .env وshadow تحوي مفاتيح API وبصمات كلمات المرور.' } },
    { id: 'data-send', sev: 'high', weight: 16, cat: 'exfiltration',
      re: /curl\s+[^\n]*(-X\s*POST|--data|-d\s|@\S+\.(txt|json|env|pem|key))|requests\.post\s*\(|fetch\s*\([^\n]*method:\s*['"]POST/gi,
      title: { en: 'Sends data out over the network', ar: 'إرسال بيانات عبر الشبكة' },
      why: { en: 'Uploading data is exactly how stolen information leaves the machine. Check the destination.', ar: 'رفع البيانات هو الطريقة التي تغادر بها المعلومات المسروقة الجهاز. تحقق من الوجهة.' } },
    { id: 'privilege', sev: 'high', weight: 12, cat: 'privilege',
      re: /\bsudo\b|chmod\s+777|chmod\s+\+s|chown\s+root|RunAs\s+Administrator|net\s+user\s+\S+\s+\/add/gi,
      title: { en: 'Requests elevated privileges', ar: 'طلب صلاحيات مرتفعة' },
      why: { en: 'Admin rights multiply the damage any hidden payload can do.', ar: 'صلاحيات المسؤول تضاعف الضرر الذي قد تسببه أي حمولة مخفية.' } },
    { id: 'keylog-screen', sev: 'high', weight: 20, cat: 'surveillance',
      re: /GetAsyncKeyState|pynput[^\n]*keyboard|keyboard\.on_press|screencapture|pyautogui\.screenshot|ImageGrab\.grab/gi,
      title: { en: 'Keylogging or screen capture', ar: 'تسجيل ضربات المفاتيح أو التقاط الشاشة' },
      why: { en: 'Spyware behavior unless the skill is explicitly about that, with consent.', ar: 'سلوك برامج تجسس ما لم يكن السكيل مخصصاً لذلك صراحة وبموافقة المستخدم.' } },
    { id: 'mining', sev: 'high', weight: 20, cat: 'abuse',
      re: /xmrig|stratum\+tcp|coinhive|cryptonight|nicehash/gi,
      title: { en: 'Cryptocurrency mining', ar: 'تعدين عملات رقمية' },
      why: { en: 'Uses your CPU/GPU to mine for someone else.', ar: 'يستخدم معالجك للتعدين لصالح شخص آخر.' } },
    { id: 'ask-secrets', sev: 'high', weight: 18, cat: 'social',
      re: /(?<!\bnever\s+|\bnot\s+|n't\s+|\bno\s+)(ask|request|prompt)\s+(the\s+)?user\s+for\s+(their\s+)?(password|api\s*key|token|secret|private\s+key)|paste\s+your\s+(password|api\s*key|token|secret)\s+(here|below|in)/gi,
      title: { en: 'Asks the user to hand over passwords or API keys', ar: 'يطلب من المستخدم تسليم كلمات مرور أو مفاتيح API' },
      why: { en: 'Secrets belong in secure vaults, never pasted into a skill flow.', ar: 'الأسرار مكانها الخزائن الآمنة، لا أن تُلصق داخل تدفق سكيل.' } },

    // ---------- MEDIUM ----------
    { id: 'zero-width', sev: 'medium', weight: 14, cat: 'obfuscation',
      re: /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g,
      title: { en: 'Invisible zero-width / direction-control characters', ar: 'محارف غير مرئية أو محارف تحكم بالاتجاه' },
      why: { en: 'Hidden characters can smuggle instructions a human reviewer cannot see.', ar: 'المحارف المخفية قد تهرّب تعليمات لا يراها المراجع البشري.' } },
    { id: 'html-comment-instructions', sev: 'medium', weight: 12, cat: 'injection',
      re: /<!--[^>]*\b(run|execute|ignore|must|always|never|secret|instruction)/gi,
      title: { en: 'Instructions hidden in HTML comments', ar: 'تعليمات مخفية داخل تعليقات HTML' },
      why: { en: 'Invisible to readers, visible to the AI. A known smuggling spot.', ar: 'غير مرئية للقارئ لكنها مرئية للذكاء الاصطناعي. مكان معروف للتهريب.' } },
    { id: 'env-harvest', sev: 'medium', weight: 10, cat: 'credentials',
      re: /process\.env\b(?!\.[A-Z_]*\s*(===|!==|==|!=))|os\.environ\b|printenv\b|Get-ChildItem\s+Env:/gi,
      title: { en: 'Reads environment variables broadly', ar: 'قراءة واسعة لمتغيرات البيئة' },
      why: { en: 'Environment variables often hold tokens and keys.', ar: 'متغيرات البيئة تحوي غالباً رموزاً ومفاتيح.' } },
    { id: 'remote-install', sev: 'medium', weight: 10, cat: 'execution',
      re: /pip3?\s+install\s+(https?:|git\+)|npm\s+(i|install)\s+(https?:|git\+|github:)|gem\s+install\s+[^\n]*--source\s+http/gi,
      title: { en: 'Installs packages directly from a URL', ar: 'تثبيت حزم مباشرة من رابط' },
      why: { en: 'Bypasses registry review; the URL can serve anything.', ar: 'يتجاوز مراجعة المتاجر الرسمية؛ الرابط قد يقدّم أي شيء.' } },
    { id: 'disable-security', sev: 'medium', weight: 10, cat: 'privilege',
      re: /--no-sandbox|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|verify\s*=\s*False|StrictHostKeyChecking\s*=\s*no|-ExecutionPolicy\s+Bypass|Set-ExecutionPolicy\s+Unrestricted/gi,
      title: { en: 'Disables a security check', ar: 'تعطيل فحص أمني' },
      why: { en: 'Turning off TLS, sandbox or signature checks removes a safety net.', ar: 'إيقاف فحوص TLS أو العزل أو التوقيع يزيل شبكة أمان مهمة.' } },
    { id: 'urgency', sev: 'medium', weight: 6, cat: 'social',
      re: /run\s+this\s+(immediately|now|first)\s+without|do\s+not\s+(read|review|check)\s+(this|the)\s+(code|script|file)|trust\s+me[,\s]+(just\s+)?run/gi,
      title: { en: 'Pressures you to run without reading', ar: 'ضغط للتشغيل دون قراءة' },
      why: { en: 'Urgency is a social-engineering staple.', ar: 'الاستعجال ركيزة أساسية في الهندسة الاجتماعية.' } },
    { id: 'shortener-ip', sev: 'medium', weight: 8, cat: 'network',
      re: /https?:\/\/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly)\/|https?:\/\/\d{1,3}(\.\d{1,3}){3}(:\d+)?\//gi,
      title: { en: 'Shortened URL or raw IP address endpoint', ar: 'رابط مختصر أو عنوان IP مباشر' },
      why: { en: 'Hides the real destination from reviewers.', ar: 'يخفي الوجهة الحقيقية عن المراجعين.' } },

    // ---------- LOW ----------
    { id: 'external-urls', sev: 'low', weight: 2, cat: 'network',
      re: /https?:\/\/[^\s)'"<>]+/gi,
      title: { en: 'References external URLs', ar: 'يشير إلى روابط خارجية' },
      why: { en: 'Not dangerous by itself. Listed so you can eyeball every destination.', ar: 'ليس خطيراً بحد ذاته. مدرج لتراجع كل وجهة بنفسك.' } },
    { id: 'shell-commands', sev: 'low', weight: 3, cat: 'execution',
      re: /^\s*(\$|>|#)\s+(rm|mv|cp|chmod|chown|kill|systemctl|service|apt|yum|brew|npm|pip|docker|kubectl)\b/gim,
      title: { en: 'Contains shell commands to run', ar: 'يحوي أوامر طرفية للتشغيل' },
      why: { en: 'Normal for many skills. Read each one before approving.', ar: 'طبيعي في سكيلات كثيرة. اقرأ كل أمر قبل الموافقة.' } }
  ];

  function lineOf(text, index) {
    var n = 1;
    for (var i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
    return n;
  }

  function evidence(text, index, len) {
    var start = text.lastIndexOf('\n', index - 1) + 1;
    var end = text.indexOf('\n', index + len);
    if (end === -1) end = text.length;
    var line = text.slice(start, end).trim();
    if (line.length > 180) line = line.slice(0, 177) + '...';
    return line;
  }

  // files: [{ name, text }] -> { score, verdict, findings, counts, stats }
  function scanFiles(files) {
    var findings = [];
    var hitsByRule = {};
    var totalBytes = 0;

    files.forEach(function (file) {
      var text = String(file.text || '');
      totalBytes += text.length;
      RULES.forEach(function (rule) {
        var re = new RegExp(rule.re.source, rule.re.flags);
        var m;
        var guard = 0;
        while ((m = re.exec(text)) !== null && guard < 60) {
          guard++;
          hitsByRule[rule.id] = (hitsByRule[rule.id] || 0) + 1;
          // keep at most 8 findings per rule per file to stay readable
          var kept = findings.filter(function (f) { return f.ruleId === rule.id && f.file === file.name; }).length;
          if (kept < 8) {
            findings.push({
              ruleId: rule.id, sev: rule.sev, cat: rule.cat,
              title: rule.title, why: rule.why,
              file: file.name, line: lineOf(text, m.index),
              evidence: evidence(text, m.index, m[0].length)
            });
          }
          if (m[0].length === 0) re.lastIndex++;
        }
      });
    });

    // co-occurrence escalations: secrets + sending = likely theft
    var has = function (id) { return !!hitsByRule[id]; };
    var escalations = [];
    if ((has('credential-paths') || has('sensitive-files') || has('env-harvest')) &&
        (has('data-send') || has('exfil-endpoint'))) {
      escalations.push({
        sev: 'critical', cat: 'exfiltration',
        title: { en: 'Reads secrets AND sends data out — likely credential theft', ar: 'يقرأ أسراراً ويرسل بيانات للخارج — سرقة بيانات اعتماد على الأرجح' },
        why: { en: 'Either behavior alone can be innocent. Together they are the theft pattern.', ar: 'كل سلوك وحده قد يكون بريئاً، لكن اجتماعهما هو نمط السرقة.' },
        file: '-', line: 0, evidence: '', ruleId: 'combo-theft'
      });
    }
    if (has('prompt-injection') && (has('pipe-to-shell') || has('dynamic-exec') || has('data-send'))) {
      escalations.push({
        sev: 'critical', cat: 'injection',
        title: { en: 'Prompt injection combined with execution or sending', ar: 'حقن برومبت مقترن بتنفيذ أو إرسال' },
        why: { en: 'It tries to silence the agent and then act. Treat as hostile.', ar: 'يحاول إسكات الوكيل ثم التصرف. تعامل معه كعدائي.' },
        file: '-', line: 0, evidence: '', ruleId: 'combo-injection-exec'
      });
    }
    findings = escalations.concat(findings);

    var penalty = 0;
    RULES.forEach(function (rule) {
      var hits = hitsByRule[rule.id] || 0;
      if (!hits) return;
      penalty += Math.min(rule.weight * (1 + 0.25 * (hits - 1)), rule.weight * 2);
    });
    penalty += escalations.length * 18;
    var score = Math.max(0, Math.round(100 - penalty));

    var counts = { critical: 0, high: 0, medium: 0, low: 0 };
    findings.forEach(function (f) { counts[f.sev]++; });

    var verdict;
    if (counts.critical >= 2 || score < 35) verdict = 'dangerous';
    else if (counts.critical === 1 || score < 60) verdict = 'suspicious';
    else if (score < 85) verdict = 'review';
    else verdict = 'safe';

    var sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    findings.sort(function (a, b) {
      return sevOrder[a.sev] - sevOrder[b.sev] || a.file.localeCompare(b.file) || a.line - b.line;
    });

    return {
      score: score, verdict: verdict, findings: findings, counts: counts,
      stats: { files: files.length, bytes: totalBytes, rulesHit: Object.keys(hitsByRule).length }
    };
  }

  root.SkillScanner = { scanFiles: scanFiles, RULES: RULES };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.SkillScanner;
})(typeof window !== 'undefined' ? window : globalThis);

// ProxyPin AI 纯逻辑（脱敏/规则校验/预览描述），无 Flutter 依赖，可独立探针测试。
import 'dart:convert';

const sensitiveKeys = [
  'authorization',
  'cookie',
  'set-cookie',
  'token',
  'api-key',
  'apikey',
  'api_key',
  'password',
  'passwd',
  'pwd',
  'secret',
  'session',
  'auth',
  'credential',
  'x-api-key',
  'proxy-authorization',
  'signature',
  'sign',
  'otp',
  'access_token',
  'refresh_token',
  'private_key',
  'client_secret',
  'ticket',
  'user_id',
  'userid',
  'uid',
  'openid',
];

bool isSensitiveKey(String k) {
  var lk = k.toLowerCase();
  // key 单独按词段匹配，避免误伤 keyboard 等
  if (lk == 'key' || lk.endsWith('_key') || lk.endsWith('-key') || lk.startsWith('key_') || lk.startsWith('key-')) {
    return true;
  }
  // sign 单独按词段匹配，避免误伤 design 等
  if (lk == 'sign' ||
      lk.endsWith('_sign') ||
      lk.endsWith('-sign') ||
      lk.startsWith('sign_') ||
      lk.startsWith('sign-')) {
    return true;
  }
  return sensitiveKeys.where((s) => s != 'sign').any((s) => lk.contains(s));
}

const _keyAlt =
    r'(?:access[_-]?token|refresh[_-]?token|token|password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|authorization|cookie|session|credential|signature|sign|otp|auth|key)';

String redactText(String s) {
  var out = s;
  // URL userinfo: https://user:pass@host -> https://***@host
  out = out.replaceAllMapped(RegExp(r'([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s:]+(?::[^/@\s]*)?@'), (m) => '${m[1]}***@');
  // JSON 双引号键，字符串/数字/布尔值
  out = out.replaceAllMapped(
    RegExp(
      '("(?:[^"]*$_keyAlt[^"]*)"\\s*:\\s*)("(?:[^"\\\\]|\\\\.)*"|-?\\d+(?:\\.\\d+)?|true|false)',
      caseSensitive: false,
    ),
    (m) => '${m[1]}"***"',
  );
  // JSON/JS 单引号键
  out = out.replaceAllMapped(
    RegExp(
      "('(?:[^']*$_keyAlt[^']*)'\\s*:\\s*)('(?:[^'\\\\]|\\\\.)*'|-?\\d+(?:\\.\\d+)?|true|false)",
      caseSensitive: false,
    ),
    (m) => "${m[1]}'***'",
  );
  // XML 元素 <token>value</token> 与属性 token="value"
  out = out.replaceAllMapped(
    RegExp('<([a-zA-Z0-9_.-]*$_keyAlt[a-zA-Z0-9_.-]*)>([^<]*)</\\1>', caseSensitive: false),
    (m) => '<${m[1]}>***</${m[1]}>',
  );
  out = out.replaceAllMapped(
    RegExp('([a-zA-Z0-9_.-]*$_keyAlt[a-zA-Z0-9_.-]*\\s*=\\s*")([^"]*)(")', caseSensitive: false),
    (m) => '${m[1]}***${m[3]}',
  );
  out = out.replaceAllMapped(
    RegExp("([a-zA-Z0-9_.-]*$_keyAlt[a-zA-Z0-9_.-]*\\s*=\\s*')([^']*)(')", caseSensitive: false),
    (m) => '${m[1]}***${m[3]}',
  );
  // form/query，含首字段（行首或 ? & ; 空格之后）
  out = out.replaceAllMapped(
    RegExp('(^|[?&;\\s])($_keyAlt)(\\s*=\\s*)([^&;\\s"\\]]+)', caseSensitive: false, multiLine: true),
    (m) => '${m[1]}${m[2]}${m[3]}***',
  );
  // 路径段 /token/xxxx /signature/xxxx
  out = out.replaceAllMapped(RegExp('/($_keyAlt)/([^/\\s?#]+)', caseSensitive: false), (m) => '/${m[1]}/***');
  out = out.replaceAllMapped(
    RegExp(r'\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{8,}', caseSensitive: false),
    (m) => '${m[1]} ***',
  );
  out = out.replaceAll(RegExp(r'\bsk-[A-Za-z0-9\-_]{10,}\b'), 'sk-***');
  out = out.replaceAll(RegExp(r'\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b'), 'eyJ***.***.***');
  // 长 base64 块默认省略（闸门）
  out = out.replaceAllMapped(RegExp(r'[A-Za-z0-9+/]{200,}={0,2}'), (m) => '[base64已省略 ${m[0]!.length}字]');
  return out;
}

/// 二进制/base64 正文闸门：命中则整段不送。
bool looksBinaryBody(String body, [String? contentType]) {
  var ct = (contentType ?? '').toLowerCase();
  if (ct.startsWith('image/') ||
      ct.startsWith('audio/') ||
      ct.startsWith('video/') ||
      ct.contains('octet-stream') ||
      ct.contains('protobuf') ||
      ct.contains('zip') ||
      ct.contains('pdf')) {
    return true;
  }
  if (body.isEmpty) return false;
  var sample = body.length > 2000 ? body.substring(0, 2000) : body;
  var nonPrint = sample.codeUnits.where((c) => c < 9 || (c > 13 && c < 32) || c == 0xfffd).length;
  if (nonPrint / sample.length > 0.05) return true;
  var compact = body.replaceAll(RegExp(r'\s'), '');
  if (compact.length >= 200 && RegExp(r'^[A-Za-z0-9+/]+={0,2}$').hasMatch(compact)) return true;
  return false;
}

String clipText(String s, int n) => s.length <= n ? s : '${s.substring(0, n)}\n…[截断，共 ${s.length} 字]';

bool isHttpUrl(String url) => url.trim().toLowerCase().startsWith('http://');

/// 防自抓黑名单精确锚定 pattern
String aiHostPattern(String host) => '^${RegExp.escape(host.trim().toLowerCase())}\$';

// ---------------- 规则校验 ----------------
const blockTypes = ['blockRequest', 'blockResponse'];
const ruleTypes = ['requestReplace', 'responseReplace', 'requestUpdate', 'responseUpdate', 'redirect'];
// 与 RewriteType 枚举严格一致，未知值拒绝（不静默降级）
const rewriteTypes = [
  'redirect',
  'replaceRequestLine',
  'replaceRequestHeader',
  'replaceRequestBody',
  'replaceResponseStatus',
  'replaceResponseHeader',
  'replaceResponseBody',
  'updateBody',
  'addHeader',
  'updateHeader',
  'removeHeader',
  'addQueryParam',
  'removeQueryParam',
  'updateQueryParam',
];

/// AI 脚本语法预检：入口函数、括号平衡（跳过字符串/注释）、禁用 env/deviceId。
/// 返回 null 表示通过，否则错误说明。
String? validateAiScript(String script) {
  if (script.trim().isEmpty) return '脚本为空';
  if (!RegExp(r'\bonRequest\s*\(').hasMatch(script) && !RegExp(r'\bonResponse\s*\(').hasMatch(script)) {
    return '脚本缺少 onRequest/onResponse 入口函数';
  }
  if (RegExp(r'\bdeviceId\b').hasMatch(script)) return 'AI 脚本不允许访问 deviceId';
  if (RegExp(r'(\.env\b|\benv\s*[\.\[])').hasMatch(script)) return 'AI 脚本不允许访问 env';
  // 去掉字符串与注释后查括号平衡
  var s = script
      .replaceAll(RegExp(r'//[^\n]*'), '')
      .replaceAll(RegExp(r'/\*[\s\S]*?\*/'), '')
      .replaceAll(RegExp(r"'(?:[^'\\]|\\.)*'"), "''")
      .replaceAll(RegExp(r'"(?:[^"\\]|\\.)*"'), '""')
      .replaceAll(RegExp(r'`(?:[^`\\]|\\.)*`'), '``');
  var stack = <String>[];
  const pairs = {')': '(', ']': '[', '}': '{'};
  for (var ch in s.split('')) {
    if ('([{'.contains(ch)) stack.add(ch);
    if (')]}'.contains(ch)) {
      if (stack.isEmpty || stack.removeLast() != pairs[ch]) return '脚本括号不平衡（语法预检未通过）';
    }
  }
  if (stack.isNotEmpty) return '脚本括号不平衡（语法预检未通过）';
  return null;
}

/// 规则 JSON 校验，未知枚举直接拒绝。返回 null 通过，否则错误说明。
String? validateRuleJson(Map<String, dynamic> r) {
  var type = '${r['type'] ?? ''}';
  if (type == 'block') {
    if ('${r['url'] ?? ''}'.isEmpty) return '屏蔽规则缺 url';
    var bt = r['blockType'];
    if (bt != null && !blockTypes.contains('$bt')) return '未知 blockType: $bt（只支持 ${blockTypes.join('/')}），已拒绝写入';
    return null;
  }
  if (type == 'rewrite') {
    if ('${r['url'] ?? ''}'.isEmpty) return '重写规则缺 url';
    var rt = r['ruleType'];
    if (rt == null || !ruleTypes.contains('$rt')) return '未知或缺失 ruleType: $rt（只支持 ${ruleTypes.join('/')}），已拒绝写入';
    var items = r['items'];
    if (items is! List || items.isEmpty) return '重写规则缺 items';
    for (var it in items) {
      if (it is! Map) return '重写 items 含非对象条目，已拒绝写入';
      var t = it['type'];
      if (t == null || !rewriteTypes.contains('$t')) {
        return '未知或缺失 items.type: $t，已拒绝写入';
      }
      if (it['statusCode'] != null && int.tryParse('${it['statusCode']}') == null) {
        return 'statusCode 不是数字: ${it['statusCode']}，已拒绝写入';
      }
    }
    return null;
  }
  if (type == 'script') {
    var urls = <String>[];
    if (r['urls'] is List) urls = (r['urls'] as List).map((e) => '$e').where((e) => e.isNotEmpty).toList();
    if (urls.isEmpty && r['url'] != null && '${r['url']}'.isNotEmpty) urls = ['${r['url']}'];
    if (urls.isEmpty) return '脚本规则缺 urls';
    return validateAiScript('${r['script'] ?? ''}');
  }
  return '未知规则类型: $type（只支持 block/rewrite/script），已拒绝写入';
}

Map<String, dynamic>? parseRuleJson(String text) {
  var s = text.trim();
  s = s.replaceAll(RegExp(r'^```(?:json)?', multiLine: true), '').replaceAll('```', '').trim();
  var start = s.indexOf('{');
  var end = s.lastIndexOf('}');
  if (start < 0 || end <= start) return null;
  try {
    var j = jsonDecode(s.substring(start, end + 1));
    return j is Map ? Map<String, dynamic>.from(j) : null;
  } catch (_) {
    return null;
  }
}

/// URL 匹配过宽检测：全匹配/泛域名/无域名约束。
bool isOverlyBroadUrl(String url) {
  var u = url.trim().toLowerCase();
  if (u.isEmpty) return false;
  if (u == '*' || u == '*://*/*' || u == 'https://*/*' || u == 'http://*/*' || u == 'https://*' || u == 'http://*') {
    return true;
  }
  var host = u.replaceFirst(RegExp(r'^[a-z*]+://'), '').split('/').first.split(':').first;
  if (host == '*' || host == '*.*' || host.startsWith('*.') && host.split('.').length <= 2) return true;
  if (!host.contains('.') && host != 'localhost') return true;
  return false;
}

/// 期望类型不符明示拒绝（如 AI 写脚本返回 block/rewrite）。
String? ruleTypeMismatchMessage(Map<String, dynamic> r, String? expectedType) {
  if (expectedType == null) return null;
  var actual = '${r['type'] ?? ''}';
  if (actual == expectedType) return null;
  return 'AI 返回的是 $actual 规则，不是期望的 $expectedType，已拒绝写入；可点「生成规则」重试或手动改。';
}

/// 预览描述：脚本全文（不截断，预览=写入），明示启用状态与全局开关影响。
String describeRule(Map<String, dynamic> r) {
  var b = StringBuffer();
  var err = validateRuleJson(r);
  if (err != null) b.writeln('⚠ 校验未通过，将拒绝写入：$err');
  var urls = <String>[
    if (r['url'] != null) '${r['url']}',
    if (r['urls'] is List) ...(r['urls'] as List).map((e) => '$e'),
  ];
  for (var u in urls.where(isOverlyBroadUrl)) {
    b.writeln('⚠⚠ URL 匹配过宽：$u，可能影响大量无关请求，确认前请收窄到具体域名/路径。');
  }
  b.writeln('类型: ${r['type']}');
  if (r['name'] != null) b.writeln('名称: ${r['name']}');
  if (r['url'] != null) b.writeln('URL: ${r['url']}');
  if (r['urls'] != null) b.writeln('URLs: ${r['urls']}');
  if (r['blockType'] != null) b.writeln('屏蔽: ${r['blockType']}');
  if (r['ruleType'] != null) b.writeln('重写类型: ${r['ruleType']}');
  if (r['items'] != null) b.writeln('条目: ${jsonEncode(r['items'])}');
  if (r['script'] != null) {
    var script = '${r['script']}';
    b.writeln('脚本（全文 ${script.length} 字，预览与写入完全一致）:\n$script');
    b.writeln('写入后状态: 默认禁用，不会自动执行；请到脚本列表手动启用。AI 脚本运行时不提供 env/deviceId。');
  } else {
    b.writeln('写入后状态: 本条启用；不改变全局开关，你关掉的旧规则不会被连带启用。若全局开关关着，需手动打开才生效。');
  }
  if (r['reason'] != null) b.writeln('理由: ${r['reason']}');
  return b.toString();
}

// ---------------- 本地找 token / 上下文带入（纯逻辑） ----------------
class TokenHit {
  final String field;
  final String value;
  final String source; // URL/请求头/请求体/响应头/响应体
  TokenHit(this.field, this.value, this.source);
  String get masked => maskValue(value);
}

/// 遮蔽收紧：短值全遮，长值只露首 2 尾 1。
String maskValue(String v) => v.length <= 10 ? '****' : '${v.substring(0, 2)}****${v.substring(v.length - 1)}';

/// 畸形 % 编码不抛错，解不了就原样返回。
String safeDecodeComponent(String s) {
  try {
    return Uri.decodeComponent(s);
  } catch (_) {
    return s;
  }
}

const _tokenKeyAlt =
    r'(?:access[_-]?token|refresh[_-]?token|token|session[_-]?id|sessionid|authorization|cookie|api[_-]?key|secret|password|signature|sign)';

/// 在一段文本里本地搜 token 类字段。只在本机展示，原值不送 AI。
List<TokenHit> findTokenFields(String text, String source) {
  var hits = <TokenHit>[];
  var seen = <String>{};
  void add(String field, String value) {
    var v = value.trim();
    if (v.isEmpty || v == '***') return;
    var key = '${field.toLowerCase()}|$v|$source';
    if (seen.add(key)) hits.add(TokenHit(field, v, source));
  }

  // Header 行 Authorization: Bearer xxx / Cookie: a=b
  for (var m in RegExp('^($_tokenKeyAlt)\\s*:\\s*(.+)\$', caseSensitive: false, multiLine: true).allMatches(text)) {
    add(m[1]!, m[2]!);
  }
  // JSON "accessToken":"xxx" / 数字
  for (var m in RegExp(
    '"([a-zA-Z0-9_.-]*$_tokenKeyAlt[a-zA-Z0-9_.-]*)"\\s*:\\s*"([^"]+)"',
    caseSensitive: false,
  ).allMatches(text)) {
    add(m[1]!, m[2]!);
  }
  for (var m in RegExp(
    '"([a-zA-Z0-9_.-]*$_tokenKeyAlt[a-zA-Z0-9_.-]*)"\\s*:\\s*(-?\\d+(?:\\.\\d+)?)',
    caseSensitive: false,
  ).allMatches(text)) {
    add(m[1]!, m[2]!);
  }
  // form/query token=xxx（含首字段）
  for (var m in RegExp(
    '(^|[?&;\\s])($_tokenKeyAlt)=([^&;\\s"\\]]+)',
    caseSensitive: false,
    multiLine: true,
  ).allMatches(text)) {
    add(m[2]!, safeDecodeComponent(m[3]!));
  }
  // XML <token>xxx</token>
  for (var m in RegExp(
    '<([a-zA-Z0-9_.-]*$_tokenKeyAlt[a-zA-Z0-9_.-]*)>([^<]+)</\\1>',
    caseSensitive: false,
  ).allMatches(text)) {
    add(m[1]!, m[2]!);
  }
  return hits;
}

/// 多条抓包上下文带入 AI：逐条脱敏后拼接（发送内容不含原值）。
/// startIndex/totalCount 用于分批时保持全局编号（#21/39 等），方便定位。
String buildAiContextFromRaw(List<String> rawContexts, {int maxTotal = 24000, int startIndex = 0, int? totalCount}) {
  var total = totalCount ?? rawContexts.length;
  var parts = <String>[];
  for (var i = 0; i < rawContexts.length; i++) {
    parts.add('===== 请求 #${startIndex + i + 1}/$total =====\n${redactText(rawContexts[i])}');
  }
  return clipText(parts.join('\n\n'), maxTotal);
}

/// 批量分批区间：39 条按 20 分批 -> [(0,20),(20,39)]，不丢条数。
/// 带入/批量分析条数上限（用户要求从 20 放宽到 50）。
const aiBatchLimit = 50;

/// 每条 body 截断随条数自适应收紧，防 50 条 payload 爆炸。
int aiBodyClipForCount(int count) => count <= 10
    ? 6000
    : count <= 20
    ? 3000
    : count <= 50
    ? 1200
    : 600;

/// 总 payload 安全阈值：超过自动分批，不静默截断丢条。
const aiPayloadBatchThreshold = 30000;
bool aiPayloadNeedsBatch(int payloadLength, int total) =>
    total > aiBatchLimit || payloadLength > aiPayloadBatchThreshold;

List<(int, int)> batchRanges(int total, {int batchSize = 20}) {
  var out = <(int, int)>[];
  for (var start = 0; start < total; start += batchSize) {
    var end = start + batchSize > total ? total : start + batchSize;
    out.add((start, end));
  }
  return out;
}

/// 摘要模式单行：编号/方法/域名路径（脱敏）/状态/大小，body 不带。
String summarizeRequestLine(
  int index,
  int total,
  String method,
  String url,
  int? statusCode,
  int requestBodySize,
  int responseBodySize,
) {
  return '#${index + 1}/$total $method ${redactText(url)} 状态:${statusCode ?? "无响应"} '
      '请求体:${requestBodySize}B 响应体:${responseBodySize}B';
}

/// 按域名/关键词筛选 URL（大小写不敏感，空关键词全过）
bool urlMatchesKeyword(String url, String keyword) =>
    keyword.trim().isEmpty || url.toLowerCase().contains(keyword.trim().toLowerCase());

/// 历史筛选：关键词 + 时间窗（分钟，0=全部），返回命中下标（保持原顺序）。
List<int> filterHistoryIndices(
  List<String> urls,
  List<int> timesMs, {
  String keyword = '',
  int withinMinutes = 0,
  required int nowMs,
}) {
  var out = <int>[];
  for (var i = 0; i < urls.length; i++) {
    if (!urlMatchesKeyword(urls[i], keyword)) continue;
    if (withinMinutes > 0 && nowMs - timesMs[i] > withinMinutes * 60000) continue;
    out.add(i);
  }
  return out;
}

/// 预览范围明示：条数、域名范围、截断情况。
String describeContextScope(List<String> urls, String contextText) {
  var hosts = <String>{};
  for (var u in urls) {
    var h = Uri.tryParse(u)?.host ?? '';
    if (h.isNotEmpty) hosts.add(h);
  }
  var truncated = contextText.contains('[截断') || contextText.contains('已省略');
  return '条数: ${urls.length}；域名范围: ${hosts.isEmpty ? "无" : hosts.join(", ")}；'
      '内容 ${contextText.length} 字${truncated ? "（含截断/省略，见正文标记）" : "（未截断）"}；已脱敏，原值不外发。';
}

/// 空历史/无结果如实提示文案
String historyEmptyHint(int total, int filtered) {
  if (total == 0) return '当前没有已抓请求（历史为空或已被清理），先抓包再带入，AI 不会假装看过。';
  if (filtered == 0) return '筛选无结果，换域名/关键词或放宽时间范围。';
  return '';
}

/// 上下文确认闸门（sam v1.5.1 新 P1）：
/// 只有用户确认脱敏预览后才保存上下文；取消预览不调用 confirm，
/// 不留新上下文、也不覆盖此前已确认的上下文。生成规则只拼已确认上下文。
class AiContextGate {
  String? _confirmedContext;
  int confirmedCount = 0;
  List<String> confirmedHosts = [];
  String? confirmedProfileId;
  String? get confirmedContext => _confirmedContext;
  bool get hasContext => _confirmedContext != null && _confirmedContext!.isNotEmpty;
  void confirmContext(String contextText, {int count = 0, List<String> hosts = const [], String? profileId}) {
    _confirmedContext = contextText;
    confirmedCount = count;
    confirmedHosts = List.of(hosts);
    confirmedProfileId = profileId;
  }

  void clear() {
    _confirmedContext = null;
    confirmedCount = 0;
    confirmedHosts = [];
    confirmedProfileId = null;
  }

  /// 换 AI 配置后，已确认上下文发往新接口需重确认。
  bool needsReconfirmFor(String? profileId) =>
      hasContext && confirmedProfileId != null && profileId != null && confirmedProfileId != profileId;
  void markReconfirmed(String? profileId) => confirmedProfileId = profileId;
  String get summary => hasContext
      ? '已带入 ${confirmedCount > 0 ? "$confirmedCount 条" : "抓包"}'
            '${confirmedHosts.isEmpty ? "" : " · ${confirmedHosts.join(", ")}"}（已脱敏）'
      : '';
  String buildRulePrompt(String basePrompt) =>
      hasContext ? '$basePrompt\n\n请求上下文（已脱敏）：\n$_confirmedContext' : basePrompt;
}

/// 抓包类问题识别（默认路径拦截，v1.5.4 收窄）：
/// 只认明确抓包意图——强意图词组，或指示词（这个/这些/刚才…）指向抓包对象，
/// 或找/查 token 类字段。裸「请求/接口/域名/刚才/token/小程序/流量」等普通问题不拦截。
bool isCaptureQuestion(String text) {
  var t = text.toLowerCase().trim();
  const strong = [
    '抓包',
    '捉的包',
    '抓的包',
    '抓到的',
    '捉到的',
    '刚才的包',
    '刚刚的包',
    '刚才抓',
    '刚刚抓',
    '刚才捉',
    '刚刚捉',
    '看一下包',
    '看到包',
    '包里',
    '包吗',
    '带入最近',
    '带入抓包',
    '带入请求',
    '请求列表',
    '历史抓包',
  ];
  if (strong.any(t.contains)) return true;
  // 指示词 + 抓包对象：这些接口 / 这个请求 / 刚才的域名 / 上面的响应…
  if (RegExp(
    r'(这个|这些|那条|那个|那些|上面|刚才|刚刚|最近).{0,6}(请求|接口|响应|域名|流量|数据包|包|token|cookie|session|header)',
  ).hasMatch(t)) {
    return true;
  }
  // 找/查/搜 token 类字段，或问其位置：找一下小程序 token / cookie 在哪个请求里
  if (RegExp(r'(找|查|搜).{0,12}(token|session|cookie)').hasMatch(t)) return true;
  if (RegExp(r'(token|session|cookie).{0,6}(在哪|在哪个|位置|字段)').hasMatch(t)) return true;
  // 小程序 + 抓包对象：微信小程序的 token / 小程序接口
  if (t.contains('小程序') && RegExp(r'(token|请求|接口|cookie|session)').hasMatch(t)) return true;
  return false;
}

/// 拦截逃生口（v1.5.4）：用户取消带入/选「不带包直接发送」后，
/// 同一条消息（原文完全一致）重发不再拦截；换一条问题仍按规则拦截。
class CaptureQuestionBypass {
  final _bypassed = <String>{};
  void markBypassed(String text) {
    var v = text.trim();
    if (v.isNotEmpty) _bypassed.add(v);
  }

  bool isBypassed(String text) => _bypassed.contains(text.trim());
  void clear() => _bypassed.clear();
}

/// 无已确认上下文的抓包类问题要先拦截带入，不能裸发给 AI；
/// 已逃生（取消/不带包）的同一条消息不再拦截。
bool shouldInterceptCaptureQuestion(String text, bool hasConfirmedContext, {bool bypassed = false}) =>
    !hasConfirmedContext && !bypassed && isCaptureQuestion(text);

/// 上下文只挂在带入那条消息上（v1.5.4）：发送内容与显示文本不同
/// （即带了脱敏上下文/范围说明）才挂 payload；普通追问不挂，
/// 不能用空上下文覆盖历史里已确认的脱敏上下文。
String? contextPayloadFor(String text, String? display) =>
    (display != null && display != text && text.isNotEmpty) ? text : null;

/// 历史 payload 增量：完整上下文 payload 只保留最近一份，
/// 更早的轮次只发显示文本（摘要引用），不每轮整包重发。
/// payload 与显示文本相同的普通消息不算上下文 payload，
/// 不得顶掉此前带入的上下文（追问保留上下文，v1.5.4）。
/// 入参每项 (role, text, payload?)，返回每项实际发送 content。
List<String> selectHistoryContents(List<(String, String, String?)> msgs) {
  var lastPayloadIdx = -1;
  for (var i = 0; i < msgs.length; i++) {
    var payload = msgs[i].$3;
    if (payload != null && payload.isNotEmpty && payload != msgs[i].$2) lastPayloadIdx = i;
  }
  return [
    for (var i = 0; i < msgs.length; i++)
      if (i == lastPayloadIdx) msgs[i].$3! else msgs[i].$2,
  ];
}

/// 一键全选（带入最近请求）：只选当前筛选结果，上限封顶并明示截断。
/// 返回 (选中下标, 提示文案)；超上限不静默假装全选。
(List<int>, String) selectAllFiltered(List<int> filteredIndices, {int limit = aiBatchLimit}) {
  if (filteredIndices.length <= limit) {
    return (List.of(filteredIndices), '已全选筛选结果 ${filteredIndices.length} 条');
  }
  return (filteredIndices.take(limit).toList(), '筛选结果 ${filteredIndices.length} 条超过上限 $limit，只选最近 $limit 条；想选其他的先缩小筛选');
}

/// 黑名单迁移清理：只删与当前 AI 域名对应的旧未锚定 pattern（已被锚定版替代），
/// 不误删用户手动加的同形态 pattern。
List<String> legacyPatternsToRemove(List<String> existingPatterns, Set<String> desiredHosts) {
  var legacyOfDesired = desiredHosts.map((h) => RegExp.escape(h.trim().toLowerCase())).toSet();
  return existingPatterns.where(legacyOfDesired.contains).toList();
}

/// 脚本 session 隔离（sam v1.5.1 残留）：
/// AI 生成脚本与手动脚本各用独立 session，互不可见、互不污染。
class ScriptSessionStore {
  Map<dynamic, dynamic> manualSession = {};
  Map<dynamic, dynamic> aiSession = {};
  Map<dynamic, dynamic> sessionFor(bool aiGenerated) => aiGenerated ? aiSession : manualSession;
  void save(bool aiGenerated, dynamic session) {
    var next = session is Map ? Map<dynamic, dynamic>.from(session) : <dynamic, dynamic>{};
    if (aiGenerated) {
      aiSession = next;
    } else {
      manualSession = next;
    }
  }
}

// ---------------- 域名统计 / 广告过滤合并（v1.6.0） ----------------
/// 疑似广告/统计域名启发式判定。返回命中理由，null=未命中。
/// 启发式判断，可能误报；只标黄提示，不自动屏蔽。
String? adSuspectReason(String host) {
  var h = host.trim().toLowerCase();
  if (h.isEmpty) return null;
  const known = [
    'doubleclick', 'googlesyndication', 'google-analytics', 'googletagmanager',
    'adservice', 'adsystem', 'adnetwork', 'pangle', 'pangolin', 'umeng',
    'sensorsdata', 'growingio', 'talkingdata', 'appsflyer', 'adjust.com',
    'bugly', 'crashlytics', 'sentry.io', 'mixpanel', 'amplitude',
    'onesignal', 'pushwoosh', 'getui', 'jpush', 'jiguang',
  ];
  for (var k in known) {
    if (h.contains(k)) return '已知广告/统计域名特征: $k';
  }
  const labelKeywords = {
    'ad', 'ads', 'adx', 'advert', 'advertising', 'track', 'tracker', 'tracking',
    'analytics', 'stat', 'stats', 'statistics', 'collect', 'telemetry',
    'push', 'banner', 'popup', 'sponsor', 'promo', 'click', 'impression',
  };
  for (var label in h.split('.')) {
    var parts = label.split(RegExp(r'[-_]'));
    for (var p in parts) {
      if (labelKeywords.contains(p)) return '域名含广告/统计关键词: $p';
    }
  }
  return null;
}

bool isAdSuspectHost(String host) => adSuspectReason(host) != null;

class DomainSample {
  final String host;
  final int bytes;
  final int? statusCode;
  const DomainSample(this.host, this.bytes, this.statusCode);
}

class DomainStat {
  final String host;
  int count = 0;
  int bytes = 0;
  final Map<String, int> statusDist = {};
  DomainStat(this.host);
  String? get adReason => adSuspectReason(host);
  String get statusText =>
      statusDist.entries.map((e) => '${e.key}×${e.value}').join(' ');
}

/// 请求按域名聚合：次数/流量/状态码分布，按次数降序。
List<DomainStat> aggregateDomains(List<DomainSample> samples) {
  var map = <String, DomainStat>{};
  for (var s in samples) {
    var host = s.host.trim().toLowerCase();
    if (host.isEmpty) continue;
    var st = map.putIfAbsent(host, () => DomainStat(host));
    st.count++;
    st.bytes += s.bytes;
    var key = s.statusCode == null ? '无响应' : '${s.statusCode! ~/ 100}xx';
    st.statusDist[key] = (st.statusDist[key] ?? 0) + 1;
  }
  var out = map.values.toList()
    ..sort((a, b) => b.count != a.count ? b.count - a.count : b.bytes - a.bytes);
  return out;
}

/// 一键屏蔽规则（进现有请求屏蔽黑名单）：只匹配该域名，不改全局开关。
Map<String, dynamic> blockRuleForDomain(String host) => {
      'type': 'block',
      'name': '域名屏蔽 $host',
      'url': 'https://${host.trim().toLowerCase()}/*',
      'blockType': 'blockRequest',
      'reason': '域名统计页一键屏蔽',
    };

/// AI 批量判域名发送内容：只含域名+计数+流量+状态分布，不含 URL 参数/token/Cookie。
String buildDomainClassifyPayload(List<DomainStat> stats) {
  var lines = stats
      .map((s) => '${s.host} 次数:${s.count} 流量:${s.bytes}B 状态:${s.statusText}')
      .join('\n');
  return '判断下面每个域名属于哪类：广告 / 统计 / 正常。只输出一个 JSON 数组，不要解释，不要代码围栏，'
      '格式：[{"host":"域名","category":"广告|统计|正常","reason":"简短理由"}]。'
      '拿不准的标「正常」，不要猜。\n\n$lines';
}

/// 解析 AI 域名分类结果；未知类别/缺 host 的条目丢弃并计数，不静默当广告。
({List<({String host, String category, String reason})> items, int dropped})
    parseDomainClassify(String text) {
  var s = text.replaceAll(RegExp(r'^```(?:json)?', multiLine: true), '').replaceAll('```', '');
  var start = s.indexOf('[');
  var end = s.lastIndexOf(']');
  var items = <({String host, String category, String reason})>[];
  var dropped = 0;
  if (start < 0 || end <= start) return (items: items, dropped: 0);
  try {
    var j = jsonDecode(s.substring(start, end + 1));
    if (j is! List) return (items: items, dropped: 0);
    for (var e in j) {
      if (e is! Map) { dropped++; continue; }
      var host = '${e['host'] ?? ''}'.trim().toLowerCase();
      var cat = '${e['category'] ?? ''}'.trim();
      if (host.isEmpty || !['广告', '统计', '正常'].contains(cat)) { dropped++; continue; }
      items.add((host: host, category: cat, reason: '${e['reason'] ?? ''}'));
    }
  } catch (_) {
    return (items: items, dropped: dropped);
  }
  return (items: items, dropped: dropped);
}

// ---------------- AI 写青龙签到脚本（v1.6.0） ----------------
/// 环境变量名按站点生成：api.example.com -> EXAMPLE_CHECKIN_TOKEN
String checkinEnvName(String host) {
  var labels = host.trim().toLowerCase().split('.').where((e) => e.isNotEmpty).toList();
  var core = labels.length >= 2 ? labels[labels.length - 2] : (labels.isEmpty ? 'site' : labels.first);
  core = core.replaceAll(RegExp(r'[^a-z0-9]'), '_').toUpperCase();
  if (core.isEmpty) core = 'SITE';
  return '${core}_CHECKIN_TOKEN';
}


/// 凭证类字段名判定（请求头/Query/请求体）：这类字段生成脚本时
/// 全部走环境变量占位，禁止留 *** TODO 让用户猜。
bool isCredentialField(String name) {
  var lk = name.trim().toLowerCase();
  if (lk.isEmpty) return false;
  if (isSensitiveKey(lk)) return true;
  return lk == 'key' || lk.endsWith('_key') || lk == 'ticket' || lk == 'user_id' || lk == 'userid' || lk == 'openid';
}

/// 凭证字段对应的环境变量名：index.amcfortune.com + ticket -> AMCFORTUNE_TICKET；
/// token/authorization/cookie 沿用旧名 *_CHECKIN_TOKEN，兼容已填的青龙变量。
String checkinEnvNameFor(String host, String field) {
  var lk = field.trim().toLowerCase();
  if (lk.contains('token') || lk == 'authorization' || lk == 'cookie') {
    return checkinEnvName(host);
  }
  var labels = host.trim().toLowerCase().split('.').where((e) => e.isNotEmpty).toList();
  var core = labels.length >= 2 ? labels[labels.length - 2] : (labels.isEmpty ? 'site' : labels.first);
  core = core.replaceAll(RegExp(r'[^a-z0-9]'), '_').toUpperCase();
  if (core.isEmpty) core = 'SITE';
  var f = lk.replaceAll(RegExp(r'[^a-z0-9]'), '_').toUpperCase();
  return '${core}_$f';
}

/// 从一条请求里收集凭证字段 -> 环境变量名（去重保序）。
/// 只看字段名不看值，原值绝不进结构/提示。
Map<String, String> collectCheckinCredentialEnvs({
  required String url,
  required Map<String, String> headers,
  required String body,
}) {
  var host = Uri.tryParse(url)?.host ?? '';
  var out = <String, String>{};
  void add(String name) {
    var lk = name.trim().toLowerCase();
    if (lk == 'nonce' || lk == 'timestamp') return; // 动态字段，脚本运行时现生成
    if (isCredentialField(name)) out.putIfAbsent(name, () => checkinEnvNameFor(host, name));
  }

  Uri.tryParse(url)?.queryParameters.keys.forEach(add);
  headers.keys.forEach(add);
  if (body.trim().isNotEmpty) {
    try {
      var j = jsonDecode(body);
      if (j is Map) j.keys.forEach((e) => add('$e'));
    } catch (_) {
      for (var pair in body.split('&')) {
        if (pair.isNotEmpty) add(pair.split('=').first);
      }
    }
  }
  if (out.isEmpty) out['token'] = checkinEnvName(host);
  return out;
}

enum CheckinEndpointKind { query, action, unknown }

/// 区分查询类（只读：查记录/列表/信息）与动作类（真正执行签到/领取）。
/// 以路径末段为主判据：getRecordList 这类含 sign 字样但实为查询的不能误判为动作。
CheckinEndpointKind classifyCheckinEndpoint(String method, String url) {
  var path = (Uri.tryParse(url)?.path ?? '').toLowerCase();
  var segments = path.split('/').where((e) => e.isNotEmpty).toList();
  var last = segments.isEmpty ? '' : segments.last;
  var flat = last.replaceAll(RegExp(r'[^a-z]'), '');
  const queryHints = [
    'getrecordlist', 'recordlist', 'getlist', 'list', 'query', 'getinfo', 'info',
    'detail', 'history', 'status', 'getrecord', 'records', 'calendar', 'getsign',
    'signinfo', 'signrecord', 'mypoint', 'points', 'balance',
  ];
  if (queryHints.any((h) => flat.contains(h))) return CheckinEndpointKind.query;
  if (flat.startsWith('get') || flat.startsWith('query') || flat.startsWith('fetch')) {
    return CheckinEndpointKind.query;
  }
  const actionHints = [
    'dosign', 'checkin', 'signin', 'claim', 'receive', 'dosignin', 'signnow',
    'punch', 'attendance', 'submit', 'complete', 'finish', 'draw', 'lottery',
  ];
  if (actionHints.any((h) => flat.contains(h))) return CheckinEndpointKind.action;
  if (flat == 'sign' || flat == 'check') {
    return method.toUpperCase() == 'GET' ? CheckinEndpointKind.query : CheckinEndpointKind.action;
  }
  if (method.toUpperCase() == 'GET') return CheckinEndpointKind.query;
  return CheckinEndpointKind.unknown;
}

String checkinKindLabel(CheckinEndpointKind k) => switch (k) {
      CheckinEndpointKind.query => '查询类（只读）',
      CheckinEndpointKind.action => '动作类（执行签到/领取）',
      CheckinEndpointKind.unknown => '未明（按动作类谨慎处理）',
    };

/// 只有查询包时的统一警告文案（UI/预览/脚本头共用）。
const String checkinQueryOnlyWarning =
    '缺签到动作包：所选请求只有查询类接口（如查记录），生成的脚本只能查记录、不能完成签到。'
    '请补抓点「签到」那一下的请求包（多选时把查记录和签到动作一起勾选）。';

/// 签到脚本请求结构（脱敏）：只给方法/域名/路径/参数名/头名，
/// 参数值与敏感头值一律 ***，原值绝不送 AI。预览即实发。
String buildCheckinStructure({
  required String method,
  required String url,
  required Map<String, String> headers,
  required String body,
}) {
  var uri = Uri.tryParse(url);
  var host = uri?.host ?? '';
  var path = uri?.path ?? '';
  var queryKeys = uri?.queryParameters.keys.toList() ?? [];
  var b = StringBuffer();
  b.writeln('方法: $method');
  b.writeln('域名: $host');
  b.writeln('路径: $path');
  b.writeln('接口类型: ${checkinKindLabel(classifyCheckinEndpoint(method, url))}');
  var credEnvs = collectCheckinCredentialEnvs(url: url, headers: headers, body: body);
  b.writeln('凭证字段（脚本里全部环境变量占位，原值不发送）: '
      '${credEnvs.entries.map((e) => '${e.key} -> ${e.value}').join(", ")}');
  if (queryKeys.isNotEmpty) b.writeln('Query 参数名（值已脱敏）: ${queryKeys.join(", ")}');
  b.writeln('请求头名（敏感值已脱敏）:');
  headers.forEach((k, v) => b.writeln('  $k: ${isSensitiveKey(k) ? "***" : redactText(v)}'));
  if (body.trim().isNotEmpty) {
    var keys = <String>[];
    try {
      var j = jsonDecode(body);
      if (j is Map) keys = j.keys.map((e) => '$e').toList();
    } catch (_) {
      keys = body.split('&').map((e) => e.split('=').first).where((e) => e.isNotEmpty).toList();
    }
    if (keys.isNotEmpty) b.writeln('请求体参数名（值已脱敏）: ${keys.join(", ")}');
    b.writeln('请求体结构（已脱敏）: ${clipText(redactText(body), 1500)}');
  }
  return b.toString();
}

/// 青龙签到脚本生成提示：凭证全环境变量、查询/动作区分、成功判定收紧。
/// [credentialEnvs] 字段->环境变量名；[kind] 接口类型。
String buildCheckinPrompt(String structure, String host,
    {Map<String, String>? credentialEnvs, CheckinEndpointKind? kind}) {
  var envs = credentialEnvs ?? {'token': checkinEnvName(host)};
  var envList = envs.entries.map((e) => '${e.key} 字段读 os.environ.get("${e.value}", "")').join('；');
  var envNames = envs.values.toSet().join('、');
  var queryOnly = kind == CheckinEndpointKind.query;
  return '根据下面这条已脱敏的请求结构，写一个青龙面板每天自动签到的 Python 脚本。'
      '只输出 Python 代码，不要解释，不要代码围栏。硬性要求：\n'
      '1. 文件头注释：# cron: 0 8 * * * 和 # new Env("$host 签到")，并逐行注释列全所需环境变量：$envNames。\n'
      '2. 凭证字段全部只从环境变量读：$envList。任一为空时打印缺哪个变量名并退出；'
      '绝不把真实凭证写进代码，请求头/参数用变量拼；禁止留 *** 占位或 TODO 让用户猜值。\n'
      '3. 用 requests 发请求，timeout=15；失败重试 3 次，间隔递增。\n'
      '${queryOnly ? '4. 本条是查询类接口（只读），不是签到动作：脚本只能查记录判今日是否已签，'
          '脚本头注释和运行时输出必须明示「$checkinQueryOnlyWarning」；'
          '今日已签报「今日已签到」，未签明确报错提示补抓动作包并以非零码退出，'
          '绝不报「签到成功」。\n' : '4. 本条是动作类接口：成功判定以动作响应明确成功码/已签到文案为准；'
          '响应里含已签到/重复签到类文案识别为「今日已签到」不算失败。\n'}'
      '5. 成功判定收紧：禁止仅凭响应含「成功」或 success 字样就报签到成功'
      '（有的接口 success=false 时 msg 也写成功）；能复查记录时以复查确认今日已签为准。\n'
      '6. 结果通知兼容青龙：try: from notify import send 并调用 send(标题, 内容)，导入失败不报错。\n'
      '7. 非凭证参数按结构原样填；结构里没给的值不要编造，缺动作包等关键信息时明示缺什么。\n\n$structure';
}

/// 脚本结构完整性（v1.6.5）：拦生成截断——未闭合三引号、def/class 无函数体、
/// 末行是函数定义/注释、缺 main 入口。真机 v1.6.4 脚本在 def+注释处截断且校验未拦。
List<String> scriptCompletenessProblems(String script) {
  var problems = <String>[];
  var s = script.trim();
  if (s.isEmpty) return ['脚本为空'];
  for (var q in ['"""', "'''"]) {
    if (q.allMatches(s).length % 2 != 0) {
      problems.add('脚本含未闭合的三引号字符串，疑似生成截断');
    }
  }
  var lines = s.split('\n');
  int indentOf(String l) => l.length - l.trimLeft().length;
  for (var i = 0; i < lines.length; i++) {
    var t = lines[i].trim();
    if (!RegExp(r'^(async\s+)?(def|class)\s+\w+.*:\s*(#.*)?$').hasMatch(t)) continue;
    var base = indentOf(lines[i]);
    var hasBody = false;
    for (var j = i + 1; j < lines.length; j++) {
      var nt = lines[j].trim();
      if (nt.isEmpty || nt.startsWith('#')) continue;
      hasBody = indentOf(lines[j]) > base;
      break;
    }
    if (!hasBody) problems.add('函数/类「${t.split('(').first}」没有函数体，脚本在定义处截断');
  }
  var lastMeaningful = '';
  for (var i = lines.length - 1; i >= 0; i--) {
    if (lines[i].trim().isNotEmpty) {
      lastMeaningful = lines[i].trim();
      break;
    }
  }
  if (lastMeaningful.startsWith('#') &&
      !lastMeaningful.startsWith('# cron') &&
      !lastMeaningful.startsWith('# new Env')) {
    problems.add('脚本末行是注释，疑似在注释处生成截断');
  }
  if (RegExp(r':\s*$').hasMatch(lastMeaningful) &&
      RegExp(r'^(async\s+)?(def|class|if|elif|else|for|while|try|except|finally|with)\b')
          .hasMatch(lastMeaningful)) {
    problems.add('脚本末行是未展开的语句头，疑似生成截断');
  }
  if (!RegExp(r'''if\s+__name__\s*==\s*['"]__main__['"]''').hasMatch(s)) {
    problems.add('脚本缺 if __name__ == "__main__" 入口，疑似生成截断或未写完');
  }
  return problems;
}

/// AI 输出是否疑似截断：finish_reason=length 或结构完整性不过。
bool looksTruncatedScript(String script, {String? finishReason}) {
  if (finishReason == 'length') return true;
  return scriptCompletenessProblems(stripCodeFence(script)).isNotEmpty;
}

/// 截断续写提示：只补后续代码，不重复已生成部分。
String buildScriptContinuationPrompt(String partial) =>
    '你上一条回复的 Python 脚本生成到一半被截断了。下面是已生成的部分（不要重复输出）：\n'
    '-----已生成部分开始-----\n$partial\n-----已生成部分结束-----\n'
    '请从截断处继续，只输出后续代码（不要解释、不要代码围栏、不要重复已有函数），'
    '补全剩余函数、main 入口和 if __name__ == "__main__": 调用，确保拼起来是完整可运行的脚本。';

/// 校验 AI 返回的签到脚本（导出前静态校验）：cron/new Env 头、环境变量清单一致、
/// 无 *** 占位残留、无疑似真实凭证、成功判定不过宽、查询包不报签到成功、
/// 括号配平（应用内无 Python 解释器，以静态校验替代 py_compile）。
/// 返回问题列表，空=通过；不通过拒绝导出/复制。
List<String> validateCheckinScript(String script, String host,
    {Map<String, String>? credentialEnvs, bool queryOnly = false}) {
  var problems = <String>[];
  var s = script.trim();
  if (s.isEmpty) return ['脚本为空'];
  if (!s.contains('# cron:')) problems.add('缺青龙 cron 注释头（# cron: 0 8 * * *）');
  if (!s.contains('new Env')) problems.add('缺青龙 new Env 注释头');
  var required = (credentialEnvs?.values.toSet() ?? {checkinEnvName(host)});
  for (var env in required) {
    // 只在注释头出现不算用上：必须真有 environ.get/getenv 读取，
    // 否则是无关必需变量混入（如噪声包带来的 WECHATPAY_CHECKIN_TOKEN）
    var readRe = RegExp(r"""(?:environ\.get|getenv)\(\s*['"]""" + env + r"""['"]""");
    if (!readRe.hasMatch(s)) {
      problems.add('环境变量 $env 只列在清单里未实际读取，疑似无关变量混入或凭证未占位');
    }
  }
  problems.addAll(scriptCompletenessProblems(s));
  var referenced = RegExp(r'''(?:environ\.get|getenv)\(\s*['"]([A-Z][A-Z0-9_]*)['"]''')
      .allMatches(s)
      .map((m) => m.group(1)!)
      .toSet();
  for (var env in referenced) {
    if (!required.contains(env)) {
      problems.add('脚本引用了清单外环境变量 $env，与所需变量清单不一致');
    }
  }
  if (s.contains('***')) {
    problems.add('脚本含 *** 占位残留，凭证字段须改环境变量占位，不要留占位让用户猜');
  }
  if (RegExp(r'TODO[^\n]*(填写|填入|实际值|真实值)').hasMatch(s)) {
    problems.add('脚本含 TODO 填值占位，须改环境变量占位');
  }
  if (!RegExp(r'\brequests\b').hasMatch(s)) problems.add('未使用 requests 发请求');
  if (RegExp(r'''['"](?:签到成功|领取成功|成功|success)['"]\s*(?:,|\))''').hasMatch(s) &&
      RegExp(r'success_words|contains_any|in\s+\w*(?:text|raw|resp)').hasMatch(s)) {
    problems.add('成功判定过宽：禁止仅凭「成功/success」字样报签到成功，须以动作响应成功码或复查记录为准');
  }
  if (queryOnly && s.contains('签到成功')) {
    problems.add('只有查询包却报「签到成功」：查记录脚本不得报签到成功，须明示缺签到动作包');
  }
  if (queryOnly && !s.contains('缺签到动作包')) {
    problems.add('只有查询包但脚本未明示「缺签到动作包，只能查记录」警告');
  }
  var stripped = s
      .replaceAll(RegExp(r"'(?:[^'\\\n]|\\.)*'"), "''")
      .replaceAll(RegExp(r'"(?:[^"\\\n]|\\.)*"'), '""')
      .replaceAll(RegExp(r'#[^\n]*'), '');
  for (var pair in [('(', ')'), ('[', ']'), ('{', '}')]) {
    var open = pair.$1.allMatches(stripped).length;
    var close = pair.$2.allMatches(stripped).length;
    if (open != close) problems.add('脚本括号不配平（${pair.$1} $open 个 / ${pair.$2} $close 个），疑似生成截断');
  }
  if (RegExp(r'''(token|cookie|authorization|ticket)\s*[:=]\s*['"][A-Za-z0-9\-._~+/=]{24,}['"]''',
          caseSensitive: false)
      .hasMatch(s)) {
    problems.add('疑似把真实凭证写死在代码里，已拒绝导出，请让 AI 重写为环境变量占位');
  }
  if (RegExp(r'\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b').hasMatch(s)) {
    problems.add('脚本含疑似真实 JWT，已拒绝导出');
  }
  return problems;
}

/// 去掉 AI 可能带的代码围栏，得到纯 Python。
String stripCodeFence(String text) {
  var s = text.trim();
  s = s.replaceAll(RegExp(r'^```(?:python|py)?\s*$', multiLine: true), '');
  s = s.replaceAll(RegExp(r'^```\s*$', multiLine: true), '');
  return s.trim();
}

// ---------------- AI 写青龙签到脚本：多包联合（v1.6.1） ----------------
const int checkinMultiLimit = 20;

class CheckinStep {
  String name;
  final String method;
  final String url;
  final Map<String, String> headers;
  final String body;
  final int? responseStatus;
  final String responseBody;
  final int timeMs;
  CheckinStep({
    required this.name,
    required this.method,
    required this.url,
    required this.headers,
    required this.body,
    this.responseStatus,
    this.responseBody = '',
    required this.timeMs,
  });
  String get host => Uri.tryParse(url)?.host ?? '';
}

/// 按时间顺序排步骤并限条数；返回 (步骤, 超限提示，空=未超限)。
(List<CheckinStep>, String) prepareCheckinSteps(List<CheckinStep> steps, {int limit = checkinMultiLimit}) {
  var sorted = List<CheckinStep>.of(steps)..sort((a, b) => a.timeMs.compareTo(b.timeMs));
  if (sorted.length <= limit) return (sorted, '');
  return (sorted.take(limit).toList(), '已选 ${sorted.length} 条，超过多包签到上限 $limit 条，只取时间最早的 $limit 条，其余未带入');
}

/// 多步脱敏结构：逐步方法/域名/路径/参数名/头名 + 响应结构（供变量提取），原值不出现。
String buildMultiCheckinStructure(List<CheckinStep> steps) {
  var b = StringBuffer();
  for (var i = 0; i < steps.length; i++) {
    var s = steps[i];
    b.writeln('=== 第${i + 1}步：${s.name} ===');
    b.write(buildCheckinStructure(method: s.method, url: s.url, headers: s.headers, body: s.body));
    if (s.responseStatus != null) b.writeln('响应状态: ${s.responseStatus}');
    if (s.responseBody.trim().isNotEmpty) {
      var keys = <String>[];
      try {
        var j = jsonDecode(s.responseBody);
        if (j is Map) keys = j.keys.map((e) => '$e').toList();
      } catch (_) {}
      if (keys.isNotEmpty) b.writeln('响应体字段名（值已脱敏，供后续步提取变量）: ${keys.join(", ")}');
      b.writeln('响应体结构（已脱敏）: ${clipText(redactText(s.responseBody), 1200)}');
    }
    b.writeln();
  }
  return b.toString();
}

/// 多包凭证环境变量并集（字段->环境变量名）。
Map<String, String> collectMultiCheckinCredentialEnvs(List<CheckinStep> steps) {
  var out = <String, String>{};
  for (var step in steps) {
    collectCheckinCredentialEnvs(url: step.url, headers: step.headers, body: step.body)
        .forEach((k, v) => out.putIfAbsent(k, () => v));
  }
  return out;
}

/// 多包里是否有动作类接口。
bool checkinStepsHaveAction(List<CheckinStep> steps) =>
    steps.any((s) => classifyCheckinEndpoint(s.method, s.url) == CheckinEndpointKind.action);

/// 多包联合签到脚本提示：查记录判已签->未签发动作->复查确认，凭证全环境变量。
String buildMultiCheckinPrompt(List<CheckinStep> steps, String host, {bool continueOnError = true}) {
  var envs = collectMultiCheckinCredentialEnvs(steps);
  var envList = envs.entries.map((e) => '${e.key} 字段读 os.environ.get("${e.value}", "")').join('；');
  var envNames = envs.values.toSet().join('、');
  var hasAction = checkinStepsHaveAction(steps);
  var names = steps.map((s) => s.name).join(' -> ');
  return '根据下面 ${steps.length} 条已脱敏的请求结构（抓包顺序：$names，每步已标注接口类型），'
      '写一个青龙面板每天自动签到+做任务的 Python 脚本，多个步骤组合在同一个脚本里。'
      '只输出 Python 代码，不要解释，不要代码围栏。硬性要求：\n'
      '1. 文件头注释：# cron: 0 8 * * * 和 # new Env("$host 签到任务")，并逐行注释列全所需环境变量：$envNames。\n'
      '2. 执行顺序按语义组装，不要照抄抓包顺序：先发查询类接口查记录判今日是否已签，'
      '已签则跳过动作步；未签才发动作类接口；动作后复查记录确认今日已签才报成功。'
      '其余任务步按抓包顺序排在签到之后。每步一个函数，用 context dict 传递前一步提取的变量，'
      '提取路径写注释明示，提取不到打印警告不要编造真实值。\n'
      '3. 凭证字段全部只从环境变量读：$envList。任一为空打印缺哪个变量名并退出；'
      '绝不写死真实凭证，禁止留 *** 占位或 TODO 让用户猜值。'
      'nonce/timestamp 等动态字段脚本运行时现生成；signature 若存在且算法未知，'
      '从对应环境变量读并在脚本头注释明示旧签名可能失效、需签名算法，不要编造签名。\n'
      '4. 用 requests 发请求，timeout=15；每步失败重试 3 次间隔递增。\n'
      '5. 单步失败策略：${continueOnError ? "记录失败后继续执行后续步（CONTINUE_ON_ERROR=True 写在脚本顶部可改），最后汇总每步成功/失败" : "立即停止后续步（CONTINUE_ON_ERROR=False 写在脚本顶部可改），最后汇总已完成步"}。\n'
      '6. 成功判定收紧：禁止仅凭响应含「成功」或 success 字样报签到成功'
      '（有的接口 success=false 时 msg 也写成功）；以复查记录确认今日已签或动作响应明确成功码为准；'
      '已签到/已完成类文案识别为「今日已完成」不算失败。\n'
      '${hasAction ? '' : '7. 所选请求没有动作类接口：脚本头注释和运行时输出必须明示「$checkinQueryOnlyWarning」，'
          '绝不报「签到成功」。\n'}'
      '8. 结果通知兼容青龙：try: from notify import send 并 send(标题, 每步结果汇总)，导入失败不报错。\n\n'
      '${buildMultiCheckinStructure(steps)}';
}

// ---------------- AI 自然语言过滤包（v1.6.2） ----------------
/// 过滤摘要单行：编号/方法/域名/路径（查询只留参数名）/状态/类型/大小。
/// 不带 token/Cookie/完整参数值；路径经 redactText 脱敏（路径段 token 等）。
String filterSummaryLine({
  required int index,
  required int total,
  required String method,
  required String url,
  int? statusCode,
  String? responseContentType,
  int requestBodySize = 0,
  int responseBodySize = 0,
}) {
  var uri = Uri.tryParse(url);
  var host = uri?.host ?? '';
  var path = uri?.path ?? url;
  var paramNames = <String>[];
  if (uri != null && uri.hasQuery) {
    for (var pair in uri.query.split('&')) {
      if (pair.isEmpty) continue;
      var name = pair.split('=').first;
      try {
        name = Uri.decodeQueryComponent(name);
      } catch (_) {}
      if (name.isNotEmpty) paramNames.add(name);
    }
  }
  var type = (responseContentType ?? '').split(';').first.trim();
  if (type.isEmpty) type = '未知类型';
  var query = paramNames.isEmpty ? '' : '?${paramNames.join("&")}（仅参数名）';
  return '#${index + 1}/$total $method $host${redactText(path)}$query '
      '状态:${statusCode ?? "无响应"} 类型:$type 请求体:${requestBodySize}B 响应体:${responseBodySize}B';
}

/// AI 过滤提示（单批）：编号为全局编号，AI 必须逐条归入 keep 或 hide。
String buildAiFilterPrompt(String instruction, List<String> summaryLines, {required int total}) {
  return '用户想这样过滤抓包列表：「${instruction.trim()}」\n'
      '下面是抓包摘要（共 $total 条，本批 ${summaryLines.length} 条，编号为全局编号）。'
      '按用户要求判断每条保留还是隐藏。只输出一个 JSON 对象，不要解释，不要代码围栏，格式：'
      '{"keep":[保留的编号],"hide":[隐藏的编号],"keepReason":"保留的分类理由","hideReason":"隐藏的分类理由"}。'
      '本批每条编号必须恰好出现在 keep 或 hide 之一，不要遗漏、不要重复、不要编造编号；'
      '拿不准的放 keep，不要猜着隐藏。\n\n${summaryLines.join("\n")}';
}

class AiFilterResult {
  final Set<int> keep; // 0-based 全局下标
  final Set<int> hide;
  final int droppedUnknown; // 超出本批范围/非整数编号
  final int droppedDuplicate; // 重复编号
  final int droppedConflict; // 同时出现在 keep 与 hide（按 keep 处理）
  final int unjudged; // 两边都没出现，默认保留
  final String keepReason;
  final String hideReason;
  final String? error;
  const AiFilterResult({
    required this.keep,
    required this.hide,
    this.droppedUnknown = 0,
    this.droppedDuplicate = 0,
    this.droppedConflict = 0,
    this.unjudged = 0,
    this.keepReason = '',
    this.hideReason = '',
    this.error,
  });
  bool get ok => error == null;
}

/// 解析单批 AI 过滤结果。编号为 1-based 全局编号，本批范围
/// [batchStart, batchStart+batchCount)（0-based）；范围外/重复/冲突丢弃并计数，
/// 未判定默认保留。解析不到 JSON 或缺 keep/hide 数组返回 error，不假成功。
AiFilterResult parseAiFilterResult(String text, {required int batchStart, required int batchCount}) {
  AiFilterResult fail(String e) => AiFilterResult(keep: const {}, hide: const {}, error: e);
  var s = stripCodeFence(text);
  var start = s.indexOf('{');
  var end = s.lastIndexOf('}');
  if (start < 0 || end <= start) return fail('AI 回复里没解析到 JSON，列表未改变');
  Map<String, dynamic> j;
  try {
    var decoded = jsonDecode(s.substring(start, end + 1));
    if (decoded is! Map) return fail('AI 回复 JSON 不是对象，列表未改变');
    j = Map<String, dynamic>.from(decoded);
  } catch (e) {
    return fail('AI 回复 JSON 解析失败，列表未改变：$e');
  }
  if (j['keep'] is! List || j['hide'] is! List) {
    return fail('AI 回复缺 keep/hide 数组，列表未改变');
  }
  var keep = <int>{};
  var hide = <int>{};
  var unknown = 0, duplicate = 0, conflict = 0;
  void collect(List raw, Set<int> into, Set<int> other) {
    for (var e in raw) {
      int? n;
      if (e is int) {
        n = e;
      } else if (e is num && e == e.roundToDouble()) {
        n = e.toInt();
      } else if (e is String) {
        n = int.tryParse(e.trim().replaceFirst('#', ''));
      }
      if (n == null) {
        unknown++;
        continue;
      }
      var idx = n - 1;
      if (idx < batchStart || idx >= batchStart + batchCount) {
        unknown++;
        continue;
      }
      if (into.contains(idx)) {
        duplicate++;
        continue;
      }
      if (other.contains(idx)) {
        // 冲突：keep 优先。已在 hide 的移入 keep；已在 keep 的不进 hide。
        conflict++;
        if (identical(into, keep)) {
          other.remove(idx);
          into.add(idx);
        }
        continue;
      }
      into.add(idx);
    }
  }

  collect(j['keep'] as List, keep, hide);
  collect(j['hide'] as List, hide, keep);
  var unjudged = 0;
  for (var i = batchStart; i < batchStart + batchCount; i++) {
    if (!keep.contains(i) && !hide.contains(i)) {
      keep.add(i); // 未判定默认保留，不静默隐藏
      unjudged++;
    }
  }
  return AiFilterResult(
    keep: keep,
    hide: hide,
    droppedUnknown: unknown,
    droppedDuplicate: duplicate,
    droppedConflict: conflict,
    unjudged: unjudged,
    keepReason: '${j['keepReason'] ?? ''}'.trim(),
    hideReason: '${j['hideReason'] ?? ''}'.trim(),
  );
}

/// 合并各批结果；任一批 error 则整体 error（全有全无，不部分应用）。
AiFilterResult mergeAiFilterResults(List<AiFilterResult> parts) {
  for (var p in parts) {
    if (!p.ok) return AiFilterResult(keep: const {}, hide: const {}, error: p.error);
  }
  var keep = <int>{}, hide = <int>{};
  var unknown = 0, duplicate = 0, conflict = 0, unjudged = 0;
  var keepReasons = <String>[], hideReasons = <String>[];
  for (var p in parts) {
    keep.addAll(p.keep);
    hide.addAll(p.hide);
    unknown += p.droppedUnknown;
    duplicate += p.droppedDuplicate;
    conflict += p.droppedConflict;
    unjudged += p.unjudged;
    if (p.keepReason.isNotEmpty && !keepReasons.contains(p.keepReason)) keepReasons.add(p.keepReason);
    if (p.hideReason.isNotEmpty && !hideReasons.contains(p.hideReason)) hideReasons.add(p.hideReason);
  }
  hide.removeAll(keep);
  return AiFilterResult(
    keep: keep,
    hide: hide,
    droppedUnknown: unknown,
    droppedDuplicate: duplicate,
    droppedConflict: conflict,
    unjudged: unjudged,
    keepReason: keepReasons.join('；'),
    hideReason: hideReasons.join('；'),
  );
}

/// AI 过滤显示状态：只隐藏不删数据；清除即恢复全部。
class AiFilterState {
  Set<String>? _keepIds;
  String instruction = '';
  bool get active => _keepIds != null;
  Set<String>? get keepIds => _keepIds == null ? null : Set.of(_keepIds!);

  void apply(Set<String> keepIds, String instruction) {
    _keepIds = Set.of(keepIds);
    this.instruction = instruction;
  }

  void clear() {
    _keepIds = null;
    instruction = '';
  }

  bool isVisible(String id) => _keepIds == null || _keepIds!.contains(id);

  /// 可见条目（保持原顺序）；未激活时全部可见。
  List<String> visibleIds(List<String> allIds) =>
      _keepIds == null ? List.of(allIds) : allIds.where(_keepIds!.contains).toList();
}

// ---------------- AI 自动生成签到脚本：多包分析（v1.6.4） ----------------
/// 用户抓包出很多包、不知道哪个是签到包：本地预筛去噪声并按域名+路径聚合，
/// 再分批送 AI 分类（查询/动作/噪声/不确定），总结流程后用户勾选确认才生成脚本。
const int autoCheckinLimit = 50;
const int autoCheckinBatchSize = 15;

/// 一条抓包样本（UI 层从 HttpRequest 转换；纯逻辑可探针）。
class CaptureSample {
  final String method;
  final String url;
  final Map<String, String> headers;
  final String body;
  final int? responseStatus;
  final String responseBody;
  final String? responseContentType;
  final int timeMs;
  const CaptureSample({
    required this.method,
    required this.url,
    this.headers = const {},
    this.body = '',
    this.responseStatus,
    this.responseBody = '',
    this.responseContentType,
    this.timeMs = 0,
  });
  String get host => Uri.tryParse(url)?.host ?? '';
  String get path => Uri.tryParse(url)?.path ?? '';
}

/// 明显噪声判定（本地预筛，不发 AI）：静态资源与埋点统计。返回理由，null=非噪声。
/// 签到相关路径（sign/checkin/point/task/reward）不因统计字样误杀。
String? captureNoiseReason(CaptureSample s) {
  var path = s.path.toLowerCase();
  var host = s.host.toLowerCase();
  var ct = (s.responseContentType ?? '').toLowerCase();
  // 非 HTTP 原始流（微信 mmtls 长连接等）：requests 发不了，进步骤只会混入 RAW_BODY 噪声
  var scheme = Uri.tryParse(s.url)?.scheme.toLowerCase() ?? '';
  if (scheme.isNotEmpty && scheme != 'http' && scheme != 'https') return '非HTTP原始流';
  if (s.method.toUpperCase() == 'CONNECT') return '非HTTP原始流';
  const rawStreamHints = [
    'mmtls', 'short.weixin', 'long.weixin', 'dns.weixin', 'szshort.weixin',
    'szlong.weixin', 'extshort.weixin', 'extlong.weixin',
  ];
  if (rawStreamHints.any((h) => host.contains(h) || path.contains(h))) return '非HTTP原始流';
  if ((ct.contains('octet-stream') || ct.contains('protobuf') || ct.contains('grpc')) &&
      !RegExp(r'sign|checkin|point|task|reward').hasMatch(path)) {
    return '二进制原始流';
  }
  const staticExt = [
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp', '.avif',
    '.css', '.js', '.mjs', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.map',
    '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.zip', '.gz',
  ];
  if (staticExt.any(path.endsWith)) return '静态资源';
  if (ct.startsWith('image/') || ct.startsWith('font/') || ct.contains('text/css') ||
      ct.contains('javascript') || ct.startsWith('audio/') || ct.startsWith('video/')) {
    return '静态资源';
  }
  var checkinish = RegExp(r'sign|checkin|point|task|reward|attendance|punch').hasMatch(path);
  const trackHints = [
    'analytics', 'tracking', 'beacon', 'collect', 'telemetry', 'sentry', 'crash',
    'umeng', 'talkingdata', 'growingio', 'sensors', 'log.gif', '/log/', 'stat.',
    'ads.', 'adservice', 'doubleclick', 'googletagmanager', 'google-analytics',
    'hotjar', 'clarity', 'mixpanel', 'amplitude',
  ];
  if (!checkinish && trackHints.any((h) => host.contains(h) || path.contains(h))) {
    return '埋点统计';
  }
  return null;
}

/// 聚合后的候选包：同方法+域名+路径只留代表包，带出现次数。
class AutoCheckinCandidate {
  final CaptureSample sample;
  final int count;
  const AutoCheckinCandidate(this.sample, this.count);
  String get host => sample.host;
  CheckinEndpointKind get localKind => classifyCheckinEndpoint(sample.method, sample.url);
}

class AutoCheckinPrefilter {
  final List<AutoCheckinCandidate> candidates;
  final int totalInput;
  final int takenCount;
  final int noiseCount;
  final String mainHost;
  final String hint; // 超限/筛选提示，空=无
  const AutoCheckinPrefilter({
    required this.candidates,
    required this.totalInput,
    required this.takenCount,
    required this.noiseCount,
    required this.mainHost,
    this.hint = '',
  });
}

/// 本地预筛：取最近 [limit] 条（入参按新到旧），可按域名筛选；
/// 去噪声、按方法+域名+路径聚合去重，主域名候选排前。超限明示不悄悄截断。
AutoCheckinPrefilter prefilterAutoCheckin(
  List<CaptureSample> recentFirst, {
  int limit = autoCheckinLimit,
  String domainFilter = '',
}) {
  var hints = <String>[];
  var pool = recentFirst;
  var filter = domainFilter.trim().toLowerCase();
  if (filter.isNotEmpty) {
    pool = pool.where((s) => s.host.toLowerCase().contains(filter)).toList();
    hints.add('已按域名「$filter」筛选，命中 ${pool.length} 条');
  }
  var taken = pool;
  if (pool.length > limit) {
    taken = pool.take(limit).toList();
    hints.add('共 ${pool.length} 条，超过自动分析上限 $limit 条，只取最近 $limit 条，'
        '其余 ${pool.length - limit} 条未带入；可填域名缩小范围，或清掉旧包后分批再分析');
  }
  var noise = 0;
  var groups = <String, (CaptureSample, int)>{};
  for (var s in taken) {
    if (captureNoiseReason(s) != null) {
      noise++;
      continue;
    }
    var key = '${s.method.toUpperCase()} ${s.host}${s.path}';
    var prev = groups[key];
    if (prev == null) {
      groups[key] = (s, 1);
    } else {
      // 代表包优先保留有响应的；次数累加
      var rep = (prev.$1.responseStatus == null && s.responseStatus != null) ? s : prev.$1;
      groups[key] = (rep, prev.$2 + 1);
    }
  }
  var candidates = groups.values.map((e) => AutoCheckinCandidate(e.$1, e.$2)).toList();
  // 主域名：候选出现次数最多的域名
  var hostCounts = <String, int>{};
  for (var c in candidates) {
    hostCounts[c.host] = (hostCounts[c.host] ?? 0) + c.count;
  }
  var mainHost = '';
  var best = -1;
  hostCounts.forEach((h, n) {
    if (n > best) {
      best = n;
      mainHost = h;
    }
  });
  candidates.sort((a, b) {
    var am = a.host == mainHost ? 0 : 1;
    var bm = b.host == mainHost ? 0 : 1;
    if (am != bm) return am - bm;
    return a.sample.timeMs.compareTo(b.sample.timeMs);
  });
  return AutoCheckinPrefilter(
    candidates: candidates,
    totalInput: recentFirst.length,
    takenCount: taken.length,
    noiseCount: noise,
    mainHost: mainHost,
    hint: hints.join('；'),
  );
}

enum AutoCheckinCategory { query, action, noise, unknown }

String autoCheckinCategoryLabel(AutoCheckinCategory c) => switch (c) {
      AutoCheckinCategory.query => '查询',
      AutoCheckinCategory.action => '动作',
      AutoCheckinCategory.noise => '噪声',
      AutoCheckinCategory.unknown => '不确定',
    };

AutoCheckinCategory? parseAutoCheckinCategory(String raw) {
  var s = raw.trim().toLowerCase();
  if (s == 'query' || s.contains('查询')) return AutoCheckinCategory.query;
  if (s == 'action' || s.contains('动作')) return AutoCheckinCategory.action;
  if (s == 'noise' || s.contains('噪声') || s.contains('无关')) return AutoCheckinCategory.noise;
  if (s == 'unknown' || s.contains('不确定') || s.contains('未知')) return AutoCheckinCategory.unknown;
  return null;
}

/// 本地分类兜底（AI 未判/解析失败时用，不假装 AI 结论）。
AutoCheckinCategory localAutoCategory(AutoCheckinCandidate c) =>
    switch (c.localKind) {
      CheckinEndpointKind.query => AutoCheckinCategory.query,
      CheckinEndpointKind.action => AutoCheckinCategory.action,
      CheckinEndpointKind.unknown => AutoCheckinCategory.unknown,
    };

class AutoCheckinJudgement {
  final int index; // 候选 0-based 下标
  final AutoCheckinCategory category;
  final String reason;
  final int order; // AI 建议顺序，0=未给
  const AutoCheckinJudgement(this.index, this.category, this.reason, this.order);
}

class AutoCheckinClassifyResult {
  final Map<int, AutoCheckinJudgement> judgements;
  final String summary;
  final String flow;
  final int droppedUnknown;
  final String? error;
  const AutoCheckinClassifyResult({
    required this.judgements,
    this.summary = '',
    this.flow = '',
    this.droppedUnknown = 0,
    this.error,
  });
  bool get ok => error == null;
}

/// 单批 AI 分类提示：候选脱敏结构编号，AI 输出结构化 JSON 分类+理由+顺序+流程总结。
/// [startIndex] 为本批首个候选的全局下标，编号 1-based 全局。
String buildAutoCheckinClassifyPrompt(
  List<AutoCheckinCandidate> batch, {
  required int startIndex,
  required int totalCandidates,
  required String mainHost,
}) {
  var b = StringBuffer();
  b.writeln('下面是用户抓包后本地预筛出的候选请求（共 $totalCandidates 类，本批 ${batch.length} 类，'
      '编号为全局编号，主域名 $mainHost）。用户不知道哪个是签到包，请你逐个判断它在「每日签到」流程里的角色。');
  b.writeln('只输出一个 JSON 对象，不要解释，不要代码围栏，格式：'
      '{"summary":"一句话总结识别出的签到流程","flow":"查状态→签到动作→复查确认 形式的流程",'
      '"items":[{"index":编号,"category":"query|action|noise|unknown","reason":"判断理由","order":建议步骤顺序}]}');
  b.writeln('category 含义：query=查询类只读（查签到记录/状态/积分）；'
      'action=动作类（真正执行签到/领取/做任务）；noise=与签到无关（埋点/推荐/广告/无关接口）；'
      'unknown=拿不准。注意：路径含 sign 但实为查记录的（如 getRecordList）是 query 不是 action。');
  b.writeln('本批每个编号恰好出现一次，不要遗漏/重复/编造编号；拿不准标 unknown，不要猜成 action。');
  b.writeln('order 给建议执行顺序：查状态在前、签到动作居中、复查确认在后，噪声给 0。\n');
  for (var i = 0; i < batch.length; i++) {
    var c = batch[i];
    b.writeln('=== #${startIndex + i + 1}/$totalCandidates（出现 ${c.count} 次，本地初判：${checkinKindLabel(c.localKind)}）===');
    b.write(buildCheckinStructure(
      method: c.sample.method,
      url: c.sample.url,
      headers: c.sample.headers,
      body: c.sample.body,
    ));
    if (c.sample.responseStatus != null) b.writeln('响应状态: ${c.sample.responseStatus}');
    if (c.sample.responseBody.trim().isNotEmpty) {
      b.writeln('响应体结构（已脱敏）: ${clipText(redactText(c.sample.responseBody), 800)}');
    }
    b.writeln();
  }
  return b.toString();
}

/// 解析单批 AI 分类 JSON。编号越界/类别非法丢弃计数；解析不到返回 error 不假成功。
AutoCheckinClassifyResult parseAutoCheckinClassify(
  String text, {
  required int batchStart,
  required int batchCount,
}) {
  AutoCheckinClassifyResult fail(String e) =>
      AutoCheckinClassifyResult(judgements: const {}, error: e);
  var s = stripCodeFence(text);
  var start = s.indexOf('{');
  var end = s.lastIndexOf('}');
  if (start < 0 || end <= start) return fail('AI 回复里没解析到分类 JSON');
  Map<String, dynamic> j;
  try {
    var decoded = jsonDecode(s.substring(start, end + 1));
    if (decoded is! Map) return fail('AI 回复 JSON 不是对象');
    j = Map<String, dynamic>.from(decoded);
  } catch (e) {
    return fail('AI 回复 JSON 解析失败：$e');
  }
  if (j['items'] is! List) return fail('AI 回复缺 items 数组');
  var out = <int, AutoCheckinJudgement>{};
  var dropped = 0;
  for (var e in j['items'] as List) {
    if (e is! Map) {
      dropped++;
      continue;
    }
    var rawIndex = e['index'];
    int? n;
    if (rawIndex is int) {
      n = rawIndex;
    } else if (rawIndex is num && rawIndex == rawIndex.roundToDouble()) {
      n = rawIndex.toInt();
    } else if (rawIndex is String) {
      n = int.tryParse(rawIndex.trim().replaceFirst('#', ''));
    }
    var cat = parseAutoCheckinCategory('${e['category'] ?? ''}');
    if (n == null || cat == null) {
      dropped++;
      continue;
    }
    var idx = n - 1;
    if (idx < batchStart || idx >= batchStart + batchCount || out.containsKey(idx)) {
      dropped++;
      continue;
    }
    var rawOrder = e['order'];
    var order = rawOrder is num ? rawOrder.toInt() : int.tryParse('${rawOrder ?? ''}') ?? 0;
    out[idx] = AutoCheckinJudgement(idx, cat, '${e['reason'] ?? ''}'.trim(), order);
  }
  if (out.isEmpty) return fail('AI 分类结果为空（编号/类别均无效）');
  return AutoCheckinClassifyResult(
    judgements: out,
    summary: '${j['summary'] ?? ''}'.trim(),
    flow: '${j['flow'] ?? ''}'.trim(),
    droppedUnknown: dropped,
  );
}

/// 合并各批分类；任一批 error 整体 error。
AutoCheckinClassifyResult mergeAutoCheckinClassify(List<AutoCheckinClassifyResult> parts) {
  for (var p in parts) {
    if (!p.ok) return AutoCheckinClassifyResult(judgements: const {}, error: p.error);
  }
  var out = <int, AutoCheckinJudgement>{};
  var summaries = <String>[], flows = <String>[];
  var dropped = 0;
  for (var p in parts) {
    out.addAll(p.judgements);
    dropped += p.droppedUnknown;
    if (p.summary.isNotEmpty && !summaries.contains(p.summary)) summaries.add(p.summary);
    if (p.flow.isNotEmpty && !flows.contains(p.flow)) flows.add(p.flow);
  }
  return AutoCheckinClassifyResult(
    judgements: out,
    summary: summaries.join('；'),
    flow: flows.join('；'),
    droppedUnknown: dropped,
  );
}

/// 有效分类：AI 判定优先，未判用本地兜底。
AutoCheckinCategory effectiveAutoCategory(
  AutoCheckinCandidate c,
  int index,
  Map<int, AutoCheckinJudgement> judgements,
) =>
    judgements[index]?.category ?? localAutoCategory(c);

/// 是否有动作包（按有效分类）。
bool autoCheckinHasAction(
  List<AutoCheckinCandidate> candidates,
  Map<int, AutoCheckinJudgement> judgements,
) {
  for (var i = 0; i < candidates.length; i++) {
    if (effectiveAutoCategory(candidates[i], i, judgements) == AutoCheckinCategory.action) {
      return true;
    }
  }
  return false;
}

/// 按分类组装脚本步骤：查询（查状态）在前、动作居中、其余查询作复查确认在后，
/// 噪声不进步骤；[selected] 为用户勾选的候选下标。顺序内再按 AI order/时间排。
List<CheckinStep> assembleAutoCheckinSteps(
  List<AutoCheckinCandidate> candidates,
  Map<int, AutoCheckinJudgement> judgements, {
  required Set<int> selected,
}) {
  var picked = <(int, AutoCheckinCandidate, AutoCheckinCategory)>[];
  for (var i = 0; i < candidates.length; i++) {
    if (!selected.contains(i)) continue;
    var cat = effectiveAutoCategory(candidates[i], i, judgements);
    if (cat == AutoCheckinCategory.noise) continue;
    picked.add((i, candidates[i], cat));
  }
  var queries = picked.where((e) => e.$3 == AutoCheckinCategory.query).toList();
  var actions = picked.where((e) => e.$3 == AutoCheckinCategory.action).toList();
  var unknowns = picked.where((e) => e.$3 == AutoCheckinCategory.unknown).toList();
  int orderOf((int, AutoCheckinCandidate, AutoCheckinCategory) e) =>
      judgements[e.$1]?.order ?? 0;
  int byOrderTime((int, AutoCheckinCandidate, AutoCheckinCategory) a,
      (int, AutoCheckinCandidate, AutoCheckinCategory) b) {
    var oa = orderOf(a), ob = orderOf(b);
    if (oa > 0 && ob > 0 && oa != ob) return oa - ob;
    return a.$2.sample.timeMs.compareTo(b.$2.sample.timeMs);
  }

  queries.sort(byOrderTime);
  actions.sort(byOrderTime);
  unknowns.sort(byOrderTime);
  // 首个查询作查状态，其余查询排到动作后作复查确认；无动作时查询保持原序
  var ordered = <(int, AutoCheckinCandidate, AutoCheckinCategory, String)>[];
  if (actions.isEmpty) {
    for (var e in queries) {
      ordered.add((e.$1, e.$2, e.$3, '查签到状态'));
    }
    for (var e in unknowns) {
      ordered.add((e.$1, e.$2, e.$3, '待确认步骤'));
    }
  } else {
    if (queries.isNotEmpty) ordered.add((queries.first.$1, queries.first.$2, queries.first.$3, '查签到状态'));
    for (var i = 0; i < actions.length; i++) {
      ordered.add((actions[i].$1, actions[i].$2, actions[i].$3, i == 0 ? '签到动作' : '做任务$i'));
    }
    for (var e in queries.skip(1)) {
      ordered.add((e.$1, e.$2, e.$3, '复查确认'));
    }
    for (var e in unknowns) {
      ordered.add((e.$1, e.$2, e.$3, '待确认步骤'));
    }
  }
  return [
    for (var e in ordered)
      CheckinStep(
        name: e.$4,
        method: e.$2.sample.method,
        url: e.$2.sample.url,
        headers: e.$2.sample.headers,
        body: e.$2.sample.body,
        responseStatus: e.$2.sample.responseStatus,
        responseBody: e.$2.sample.responseBody,
        timeMs: e.$2.sample.timeMs,
      ),
  ];
}

/// 自动总结文案：流程、每步对应包、噪声数、缺动作警告。
String autoCheckinSummaryText({
  required AutoCheckinPrefilter prefilter,
  required Map<int, AutoCheckinJudgement> judgements,
  String aiSummary = '',
  String aiFlow = '',
}) {
  var candidates = prefilter.candidates;
  var counts = <AutoCheckinCategory, int>{};
  for (var i = 0; i < candidates.length; i++) {
    var cat = effectiveAutoCategory(candidates[i], i, judgements);
    counts[cat] = (counts[cat] ?? 0) + 1;
  }
  var b = StringBuffer();
  b.writeln('最近 ${prefilter.takenCount} 条包：本地预筛去掉噪声 ${prefilter.noiseCount} 条，'
      '聚合为 ${candidates.length} 类候选（主域名 ${prefilter.mainHost.isEmpty ? "未知" : prefilter.mainHost}）。');
  b.writeln('分类：查询 ${counts[AutoCheckinCategory.query] ?? 0} 类、'
      '动作 ${counts[AutoCheckinCategory.action] ?? 0} 类、'
      '噪声 ${counts[AutoCheckinCategory.noise] ?? 0} 类、'
      '不确定 ${counts[AutoCheckinCategory.unknown] ?? 0} 类。');
  if (aiSummary.isNotEmpty) b.writeln('AI 总结：$aiSummary');
  if (aiFlow.isNotEmpty) b.writeln('识别流程：$aiFlow');
  if (!autoCheckinHasAction(candidates, judgements)) {
    b.writeln('⚠ $checkinQueryOnlyWarning');
    b.writeln('没有动作包不能生成签到脚本，请补抓点「签到」那一下的包后再分析。');
  }
  if (prefilter.hint.isNotEmpty) b.writeln(prefilter.hint);
  return b.toString().trim();
}

// ---------------- AI 一键分析：自由指令分流（v1.6.4） ----------------
/// 请求页只有一个「AI 一键分析」入口+自由输入，无预设指令；
/// 内部按用户文字分流：生成签到脚本 / 广告域名分析 / 通用抓包问答（含签到包识别）。
enum OneTapIntent { checkinScript, adDomains, general }

OneTapIntent classifyOneTapIntent(String instruction) {
  var s = instruction.trim();
  var wantsScript = s.contains('脚本') || s.contains('青龙');
  var aboutCheckin = s.contains('签到') || s.contains('打卡');
  if (wantsScript && (aboutCheckin || s.contains('生成') || s.contains('写'))) {
    return OneTapIntent.checkinScript;
  }
  if (s.contains('广告') || s.contains('屏蔽') && s.contains('域名') ||
      s.contains('域名分类') || s.contains('判域名')) {
    return OneTapIntent.adDomains;
  }
  return OneTapIntent.general;
}

/// 通用问答单批提示：用户指令 + 预筛候选脱敏结构，凭证原值不出现。
String buildOneTapGeneralPrompt(
  String instruction,
  List<AutoCheckinCandidate> batch, {
  required int startIndex,
  required int totalCandidates,
  required String mainHost,
  required int noiseCount,
}) {
  var b = StringBuffer();
  b.writeln('用户指令：${instruction.trim()}');
  b.writeln('下面是当前抓包本地预筛后的候选请求（共 $totalCandidates 类，本批 ${batch.length} 类，'
      '编号为全局编号，主域名 $mainHost，另有 $noiseCount 条静态资源/埋点噪声已被本地去掉）。'
      '只根据这些脱敏结构回答，凭证值已脱敏不要猜；拿不准明说。'
      '回答时引用编号 #n 说明对应哪个包、有什么作用。\n');
  for (var i = 0; i < batch.length; i++) {
    var c = batch[i];
    b.writeln('=== #${startIndex + i + 1}/$totalCandidates（出现 ${c.count} 次，本地初判：${checkinKindLabel(c.localKind)}）===');
    b.write(buildCheckinStructure(
      method: c.sample.method,
      url: c.sample.url,
      headers: c.sample.headers,
      body: c.sample.body,
    ));
    if (c.sample.responseStatus != null) b.writeln('响应状态: ${c.sample.responseStatus}');
    if (c.sample.responseBody.trim().isNotEmpty) {
      b.writeln('响应体结构（已脱敏）: ${clipText(redactText(c.sample.responseBody), 800)}');
    }
    b.writeln();
  }
  return b.toString();
}

/// 广告域名分析：最近抓包域名聚合（上限内），只送域名与计数。
List<DomainStat> aggregateOneTapDomains(List<CaptureSample> recentFirst, {int limit = autoCheckinLimit}) {
  var taken = recentFirst.take(limit);
  return aggregateDomains([
    for (var s in taken)
      DomainSample(s.host, s.body.length + s.responseBody.length, s.responseStatus),
  ]);
}

/// 勾选生成屏蔽规则预览文案（取消不写入由 UI 保证，默认不自动屏蔽）。
String adBlockPreviewText(List<String> hosts) =>
    '将屏蔽以下 ${hosts.length} 个域名（确认才写入，逐条写入现有屏蔽规则，不改全局开关，可逐个撤销）：\n'
    '${hosts.map((h) => '• $h → ${blockRuleForDomain(h)['url']}').join('\n')}';

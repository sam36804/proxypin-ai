// ProxyPin AI 助手（本地改版新增，Apache-2.0）
// 多配置 / 单条分析脱敏预览 / 流式聊天 / 生成规则预览确认 / 防自抓
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:share_plus/share_plus.dart';

import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/components/host_filter.dart';
import 'package:proxypin/network/components/manager/request_block_manager.dart';
import 'package:proxypin/network/components/manager/request_rewrite_manager.dart';
import 'package:proxypin/network/components/manager/rewrite_rule.dart';
import 'package:proxypin/network/components/manager/script_manager.dart';
import 'package:proxypin/network/http/http.dart';

import 'ai_redact.dart';

export 'ai_redact.dart';

// ---------------- 配置 ----------------
class AiProfile {
  String id, name, baseUrl, apiKey, model;
  AiProfile({required this.id, required this.name, required this.baseUrl, required this.apiKey, required this.model});
  Map<String, dynamic> toJson() => {'id': id, 'name': name, 'baseUrl': baseUrl, 'apiKey': apiKey, 'model': model};
  factory AiProfile.fromJson(Map<String, dynamic> j) => AiProfile(
    id: '${j['id'] ?? ''}',
    name: '${j['name'] ?? 'AI'}',
    baseUrl: '${j['baseUrl'] ?? ''}',
    apiKey: '${j['apiKey'] ?? ''}',
    model: '${j['model'] ?? ''}',
  );
  String get maskedKey =>
      apiKey.length <= 4 ? '****' : '${apiKey.substring(0, 3)}****${apiKey.substring(apiKey.length - 2)}';
  String get host {
    var u = baseUrl.trim();
    if (!u.contains('://')) u = 'https://$u';
    return Uri.tryParse(u)?.host ?? '';
  }
}

class AiStore {
  static const _kProfiles = 'ai_profiles_v1';
  static const _kActive = 'ai_active_profile_v1';
  static const _kAiHosts = 'ai_blacklist_patterns_v1';

  /// 解析失败如实抛错，不静默当空配置（避免覆盖保存丢配置）。
  static Future<List<AiProfile>> load() async {
    var sp = await SharedPreferences.getInstance();
    var raw = sp.getString(_kProfiles);
    if (raw == null || raw.isEmpty) return [];
    try {
      return (jsonDecode(raw) as List).map((e) => AiProfile.fromJson(Map<String, dynamic>.from(e))).toList();
    } catch (e) {
      throw 'AI 配置数据损坏，解析失败（未清空、未覆盖）：$e';
    }
  }

  static Future<String?> activeId() async => (await SharedPreferences.getInstance()).getString(_kActive);
  static Future<AiProfile?> active() async {
    var list = await load();
    if (list.isEmpty) return null;
    var id = await activeId();
    return list.firstWhere((e) => e.id == id, orElse: () => list.first);
  }

  /// 保存并同步防自抓黑名单。返回警告文案（无警告 null）；失败抛错不报假成功。
  /// 黑名单与当前配置增删同步、精确锚定、不覆盖用户开关；白名单模式明示状态。
  static Future<String?> save(List<AiProfile> list, String? activeId) async {
    var sp = await SharedPreferences.getInstance();
    if (!await sp.setString(_kProfiles, jsonEncode(list.map((e) => e.toJson()).toList()))) {
      throw 'AI 配置保存失败（本地存储写入未成功）';
    }
    if (activeId != null && !await sp.setString(_kActive, activeId)) {
      throw 'AI 当前配置保存失败（本地存储写入未成功）';
    }
    var desired = list.map((e) => e.host).where((h) => h.isNotEmpty).map(aiHostPattern).toSet();
    var previous = sp.getStringList(_kAiHosts);
    if (previous == null) {
      // v1.5.0 迁移：只删与当前 AI 域名对应的旧未锚定 pattern（已被锚定版替代），
      // 不误删用户手动加的同形态 pattern；旧 AI 域名残留需用户手动清理。
      var legacy = legacyPatternsToRemove(
        HostFilter.blacklist.list.map((e) => e.pattern).toList(),
        list.map((e) => e.host).where((h) => h.isNotEmpty).toSet(),
      );
      for (var pat in legacy) {
        HostFilter.blacklist.remove(pat);
      }
    } else {
      for (var pat in previous) {
        if (!desired.contains(pat)) HostFilter.blacklist.remove(pat);
      }
    }
    for (var pat in desired) {
      HostFilter.blacklist.add(pat);
    }
    if (!await sp.setStringList(_kAiHosts, desired.toList())) {
      throw '防自抓黑名单记录保存失败';
    }
    await (await Configuration.instance).flushConfig();
    // 明示防自抓实际状态（不静默改用户开关）
    var hosts = list.map((e) => e.host).where((h) => h.isNotEmpty).toSet();
    if (hosts.isEmpty) return null;
    if (HostFilter.whitelist.enabled) {
      var captured = hosts.where((h) => HostFilter.whitelist.list.any((e) => e.hasMatch(h))).toList();
      if (captured.isNotEmpty) {
        return '当前是白名单模式，黑名单不生效，且 AI 域名 ${captured.join(", ")} 在白名单内会被抓包（直连 DIRECT 仍防自抓）。建议把 AI 域名移出白名单。';
      }
      return '当前是白名单模式，黑名单不生效；AI 域名不在白名单内会被过滤不解密，直连 DIRECT 仍防自抓。';
    }
    if (!HostFilter.blacklist.enabled) {
      return '抓包黑名单开关是关的，AI 域名排除未生效（直连 DIRECT 仍防自抓）。需要时请手动打开黑名单开关。';
    }
    return null;
  }
}

// ---------------- 请求上下文（脱敏见 ai_redact.dart） ----------------
String _clip(String s, int n) => clipText(s, n);

String _bodyForAi(String body, String? contentType, {int clip = 6000}) {
  if (body.isEmpty) return '';
  if (looksBinaryBody(body, contentType)) {
    return '[二进制/base64 正文已省略，未发送，共 ${body.length} 字]';
  }
  return _clip(redactText(body), clip);
}

String buildRequestContext(HttpRequest req, {int bodyClip = 6000}) {
  var b = StringBuffer();
  b.writeln('${req.method.name} ${redactText(req.requestUrl)}');
  b.writeln('--- 请求头 ---');
  req.headers.forEach((k, v) => b.writeln('$k: ${isSensitiveKey(k) ? "***" : redactText(v.join(", "))}'));
  var body = '';
  try {
    body = req.bodyAsString;
  } catch (_) {}
  var ct = req.headers.contentType;
  if (body.isNotEmpty) b.writeln('--- 请求体 ---\n${_bodyForAi(body, ct, clip: bodyClip)}');
  var resp = req.response;
  if (resp != null) {
    b.writeln('--- 响应 ${resp.status.code} ${resp.status.reasonPhrase} ---');
    resp.headers.forEach((k, v) => b.writeln('$k: ${isSensitiveKey(k) ? "***" : redactText(v.join(", "))}'));
    var rb = '';
    try {
      rb = resp.bodyAsString;
    } catch (_) {}
    var rct = resp.headers.contentType;
    if (rb.isNotEmpty) b.writeln('--- 响应体 ---\n${_bodyForAi(rb, rct, clip: bodyClip)}');
  }
  return b.toString();
}

/// 已抓请求来源（移动/桌面首页注册容器），AI 聊天带入最近请求/本地找 token 用。
class AiCaptureSource {
  static List<HttpRequest> Function()? provider;

  /// AI 过滤激活时由请求列表注册：只返回当前可见条目，
  /// AI 带入/域名统计/本地找 token 只作用于可见条目；清除过滤后置 null 恢复全部。
  static List<HttpRequest> Function()? visibleProvider;
  static bool get filterActive => visibleProvider != null;
  static List<HttpRequest> recent() {
    try {
      return visibleProvider?.call() ?? provider?.call() ?? [];
    } catch (_) {
      return [];
    }
  }
}

/// 多条请求脱敏上下文（预览=发送，原值不送 AI）。
/// 每条 body 截断随条数自适应收紧；startIndex/totalCount 保持全局编号。
String buildMultiRequestContext(List<HttpRequest> requests, {int startIndex = 0, int? totalCount}) {
  var clip = aiBodyClipForCount(totalCount ?? requests.length);
  return buildAiContextFromRaw(
    requests.map((r) => buildRequestContext(r, bodyClip: clip)).toList(),
    maxTotal: 60000,
    startIndex: startIndex,
    totalCount: totalCount,
  );
}

int payloadLengthHint(String contextText) => contextText.length;

/// 摘要模式上下文：编号/方法/域名路径/状态/大小，不带 body。
String buildSummaryContext(List<HttpRequest> requests) {
  var lines = <String>[];
  for (var i = 0; i < requests.length; i++) {
    var r = requests[i];
    var reqSize = 0, respSize = 0;
    try {
      reqSize = r.bodyAsString.length;
    } catch (_) {}
    try {
      respSize = r.response?.bodyAsString.length ?? 0;
    } catch (_) {}
    lines.add(
      summarizeRequestLine(i, requests.length, r.method.name, r.requestUrl, r.response?.status.code, reqSize, respSize),
    );
  }
  return lines.join('\n');
}

class LocalTokenHit {
  final HttpRequest request;
  final TokenHit hit;
  LocalTokenHit(this.request, this.hit);
}

/// 本地搜 token：只在本机，默认遮蔽展示。
List<LocalTokenHit> searchTokensLocal(List<HttpRequest> requests, {String keyword = ''}) {
  var out = <LocalTokenHit>[];
  for (var req in requests) {
    if (!urlMatchesKeyword(req.requestUrl, keyword)) continue;
    void scan(String text, String source) {
      for (var h in findTokenFields(text, source)) {
        out.add(LocalTokenHit(req, h));
      }
    }

    scan(req.requestUrl, 'URL');
    req.headers.forEach((k, v) => scan('$k: ${v.join(", ")}', '请求头'));
    try {
      scan(req.bodyAsString, '请求体');
    } catch (_) {}
    var resp = req.response;
    if (resp != null) {
      resp.headers.forEach((k, v) => scan('$k: ${v.join(", ")}', '响应头'));
      try {
        scan(resp.bodyAsString, '响应体');
      } catch (_) {}
    }
    if (out.length >= 200) break;
  }
  return out;
}

// ---------------- AI 客户端（直连，防自抓） ----------------
class AiClient {
  static String endpoint(AiProfile p) {
    var u = p.baseUrl.trim();
    if (u.endsWith('/')) u = u.substring(0, u.length - 1);
    if (u.endsWith('/chat/completions')) return u;
    return '$u/chat/completions';
  }

  /// 流式聊天，逐段回调增量文本。返回完整文本。
  static Future<String> chatStream(
    AiProfile p,
    List<Map<String, String>> messages, {
    required void Function(String delta) onDelta,
    void Function()? onReasoning,
    void Function(String? finishReason)? onFinishReason,
  }) async {
    if (p.baseUrl.trim().isEmpty || p.model.trim().isEmpty) throw '请先在 AI 设置里填接口地址和模型';
    var client = HttpClient();
    client.findProxy = (_) => 'DIRECT'; // 防自抓：不走本机代理/VPN 抓包通道
    client.connectionTimeout = const Duration(seconds: 20);
    try {
      var request = await client.postUrl(Uri.parse(endpoint(p)));
      request.headers.contentType = ContentType.json;
      if (p.apiKey.trim().isNotEmpty) request.headers.set('Authorization', 'Bearer ${p.apiKey.trim()}');
      request.headers.set('Accept', 'text/event-stream');
      request.write(jsonEncode({'model': p.model.trim(), 'messages': messages, 'stream': true}));
      var response = await request.close().timeout(const Duration(seconds: 180));
      var full = StringBuffer();
      if (response.statusCode < 200 || response.statusCode >= 300) {
        var err = await response.transform(utf8.decoder).join();
        throw 'HTTP ${response.statusCode}: ${_clip(err, 500)}';
      }
      var ctype = response.headers.contentType?.mimeType ?? '';
      if (!ctype.contains('event-stream')) {
        var text = await response.transform(utf8.decoder).join();
        try {
          var j = jsonDecode(text);
          onFinishReason?.call(j['choices']?[0]?['finish_reason'] as String?);
        } catch (_) {}
        var content = _extractContent(text);
        if (content.isNotEmpty) {
          full.write(content);
          onDelta(content);
        }
        return full.toString();
      }
      var buffer = '';
      await for (var chunk in response.transform(utf8.decoder)) {
        buffer += chunk;
        while (true) {
          var idx = buffer.indexOf('\n');
          if (idx < 0) break;
          var line = buffer.substring(0, idx).trim();
          buffer = buffer.substring(idx + 1);
          if (!line.startsWith('data:')) continue;
          var data = line.substring(5).trim();
          if (data == '[DONE]' || data.isEmpty) continue;
          try {
            var j = jsonDecode(data);
            var fr = j['choices']?[0]?['finish_reason'];
            if (fr is String && fr.isNotEmpty) onFinishReason?.call(fr);
            var delta = j['choices']?[0]?['delta'];
            if (delta is Map) {
              var reasoning = delta['reasoning_content'] ?? delta['reasoning'];
              if (reasoning is String && reasoning.isNotEmpty) onReasoning?.call();
              var c = delta['content'];
              if (c is String && c.isNotEmpty) {
                full.write(c);
                onDelta(c);
              }
            }
          } catch (_) {}
        }
      }
      if (full.isEmpty) throw 'AI 返回为空（检查模型名/接口是否支持流式）';
      return full.toString();
    } finally {
      client.close(force: true);
    }
  }

  static String _extractContent(String text) {
    try {
      var j = jsonDecode(text);
      var c = j['choices']?[0]?['message']?['content'];
      if (c is String) return c;
    } catch (_) {}
    return '';
  }
}

const _systemPrompt =
    '你是 ProxyPin 抓包助手。用简体中文简短直接回答。'
    '分析请求时说明：接口用途、关键参数、疑似广告/追踪/风控字段、异常点。'
    '不要编造看不到的数据；脱敏处标 *** 的不要猜原值。'
    '用户问抓包内容时，本应用可直接带入历史抓包分析：禁止说无法读取本地数据，'
    '禁止让用户贴请求/HAR 或上传截图；若当前对话还没有带入抓包上下文，'
    '只引导用户点输入区上方「带入最近请求」按钮选择后发送。';

/// 生成签到脚本并防截断（v1.6.5）：finish_reason=length 或结构不完整时自动续写补全，
/// 最多续 2 次；仍不完整则返回原样，由 validateCheckinScript 拦截导出并明示问题。
Future<String> generateScriptWithContinuation(
  AiProfile profile,
  String payload, {
  required void Function(String delta) onDelta,
  void Function(String status)? onStatus,
}) async {
  String? finish;
  var reply = await AiClient.chatStream(profile, [
    {'role': 'system', 'content': _systemPrompt},
    {'role': 'user', 'content': payload},
  ], onDelta: onDelta, onFinishReason: (r) => finish = r);
  var cleaned = stripCodeFence(reply);
  for (var round = 0; round < 2 && looksTruncatedScript(cleaned, finishReason: finish); round++) {
    onStatus?.call('检测到生成截断，自动续写补全（第 ${round + 1} 次）…');
    String? f2;
    var cont = await AiClient.chatStream(profile, [
      {'role': 'system', 'content': _systemPrompt},
      {'role': 'user', 'content': buildScriptContinuationPrompt(cleaned)},
    ], onDelta: onDelta, onFinishReason: (r) => f2 = r);
    cleaned = '$cleaned\n${stripCodeFence(cont)}';
    finish = f2;
  }
  return cleaned;
}

// ---------------- 规则生成 ----------------
// parseRuleJson/describeRule/validateRuleJson 在 ai_redact.dart（纯逻辑可探针）

/// 写入规则：先校验（未知枚举拒绝）、去重、不改全局开关、串行 await、失败回滚不报成功。
Future<String> applyRule(Map<String, dynamic> r) async {
  var err = validateRuleJson(r);
  if (err != null) throw err;
  var type = '${r['type']}';
  var name = '${r['name'] ?? 'AI生成规则'}';
  if (type == 'block') {
    var url = '${r['url']}';
    var bt = r['blockType'] == 'blockResponse' ? BlockType.blockResponse : BlockType.blockRequest;
    var m = await RequestBlockManager.instance;
    if (m.list.any((e) => e.url == url && e.type == bt)) {
      return '相同屏蔽规则已存在，未重复写入：$url';
    }
    var item = RequestBlockItem(true, url, bt);
    m.list.add(item);
    try {
      await m.flushConfig();
    } catch (e) {
      m.list.remove(item);
      throw '屏蔽规则写入失败已回滚：$e';
    }
    return '已写入请求屏蔽：$url（全局开关${m.enabled ? "开" : "关，需手动打开才生效"}，旧规则状态未改）';
  }
  if (type == 'rewrite') {
    var url = '${r['url']}';
    var ruleType = RuleType.values.firstWhere((e) => e.name == '${r['ruleType']}');
    var items = <RewriteItem>[];
    for (var it in r['items'] as List) {
      var map = Map<String, dynamic>.from(it as Map);
      var rt = RewriteType.values.firstWhere((e) => e.name == '${map['type']}');
      var item = RewriteItem(rt, true);
      if (map['key'] != null) item.key = '${map['key']}';
      if (map['value'] != null) item.value = '${map['value']}';
      if (map['body'] != null) item.body = '${map['body']}';
      if (map['redirectUrl'] != null) item.redirectUrl = '${map['redirectUrl']}';
      if (map['statusCode'] != null) item.statusCode = int.parse('${map['statusCode']}');
      items.add(item);
    }
    var m = await RequestRewriteManager.instance;
    var existIdx = m.rules.indexWhere((e) => e.name == name && e.url == url && e.type == ruleType);
    if (existIdx >= 0) {
      var existing = m.rules[existIdx];
      var oldItems = m.rewriteItemsCache[existing] ?? <RewriteItem>[];
      var sameItems =
          jsonEncode(oldItems.map((e) => e.toJson()).toList()) == jsonEncode(items.map((e) => e.toJson()).toList());
      if (sameItems) return '相同重写规则已存在，未重复写入：$name（$url）';
      // 同名同 URL 但 items 不同：更新已有规则，不被去重挡住
      var updated = RequestRewriteRule(
        enabled: existing.enabled,
        name: name,
        url: url,
        type: ruleType,
        rewritePath: existing.rewritePath,
        method: existing.method,
      );
      await m.updateRule(existIdx, updated, items);
      try {
        await m.flushRequestRewriteConfig();
      } catch (e) {
        throw '重写规则更新失败：$e';
      }
      return '已更新已有重写规则的条目：$name（$url）（全局开关${m.enabled ? "开" : "关"}未改，旧规则状态未改）';
    }
    var rule = RequestRewriteRule(name: name, url: url, type: ruleType);
    await m.addRule(rule, items);
    try {
      await m.flushRequestRewriteConfig();
    } catch (e) {
      m.rules.remove(rule);
      m.rewriteItemsCache.remove(rule);
      throw '重写规则写入失败已回滚：$e';
    }
    return '已写入请求重写：$name（$url）（全局开关${m.enabled ? "开" : "关，需手动打开才生效"}，旧规则状态未改）';
  }
  // script：默认禁用 + aiGenerated 隔离上下文（无 env/deviceId）
  var urls = <String>[];
  if (r['urls'] is List) urls = (r['urls'] as List).map((e) => '$e').where((e) => e.isNotEmpty).toList();
  if (urls.isEmpty) urls = ['${r['url']}'];
  var script = '${r['script']}';
  var m = await ScriptManager.instance;
  for (var e in m.list) {
    if (e.name == name && e.urls.join(',') == urls.join(',')) {
      var existing = await m.getScript(e);
      if (existing == script) return '相同脚本规则已存在，未重复写入：$name';
    }
  }
  var item = ScriptItem(false, name, urls, aiGenerated: true);
  await m.addScript(item, script);
  try {
    await m.flushConfig();
  } catch (e) {
    m.list.remove(item);
    throw '脚本规则写入失败已回滚：$e';
  }
  return '已写入 JS 脚本：$name（默认禁用，请到脚本列表手动启用；全局开关${m.enabled ? "开" : "关"}未改）';
}

const _rulePrompt =
    '根据上面的对话/请求，生成一条 ProxyPin 规则。只输出一个 JSON 对象，不要解释，不要代码围栏。格式三选一：\n'
    '屏蔽: {"type":"block","name":"名称","url":"https://*.example.com/*","blockType":"blockRequest","reason":"理由"}\n'
    '重写: {"type":"rewrite","name":"名称","url":"https://api.example.com/*","ruleType":"responseUpdate","items":[{"type":"updateBody","key":"正则","value":"替换后"}],"reason":"理由"}'
    '（ruleType 可选 requestUpdate/responseUpdate/requestReplace/responseReplace/redirect；items.type 可选 updateBody/addHeader/updateHeader/removeHeader/addQueryParam/removeQueryParam/updateQueryParam，header 类用 key/value）\n'
    '脚本: {"type":"script","name":"名称","urls":["https://api.example.com/*"],"script":"async function onResponse(context, request, response) { return response; }","reason":"理由"}';

/// http 接口明文送 Bearer Key 警告确认。非 http 直接放行。
Future<bool> confirmHttpIfNeeded(BuildContext context, String baseUrl) async {
  if (!isHttpUrl(baseUrl)) return true;
  var ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('http 明文接口警告'),
      content: const Text(
        '该接口是 http://，API Key（Bearer）和聊天内容会明文传输，同一网络下可被截获。'
        '本机/局域网自建服务风险较低，公网 http 不要用。确定继续吗？',
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
        FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('我知道风险，继续')),
      ],
    ),
  );
  return ok == true;
}

// ---------------- 设置页 ----------------
class AiSettingPage extends StatefulWidget {
  const AiSettingPage({super.key});
  @override
  State<AiSettingPage> createState() => _AiSettingPageState();
}

class _AiSettingPageState extends State<AiSettingPage> {
  List<AiProfile> _list = [];
  String? _activeId;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  Future<void> _reload() async {
    try {
      var list = await AiStore.load();
      var id = await AiStore.activeId();
      if (!mounted) return;
      setState(() {
        _list = list;
        _activeId = id ?? (list.isNotEmpty ? list.first.id : null);
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _loading = false);
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e'), duration: const Duration(seconds: 8)));
    }
  }

  /// 保存：失败如实报错，防自抓警告明示。
  Future<void> _persist() async {
    try {
      var warning = await AiStore.save(_list, _activeId);
      if (warning != null && mounted) {
        await showDialog(
          context: context,
          builder: (_) => AlertDialog(
            title: const Text('防自抓状态提示'),
            content: Text(warning),
            actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('知道了'))],
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('保存失败：$e'), duration: const Duration(seconds: 8)));
      }
      rethrow;
    }
  }

  Future<void> _edit([AiProfile? p]) async {
    var isNew = p == null;
    p ??= AiProfile(
      id: DateTime.now().millisecondsSinceEpoch.toString(),
      name: '我的AI',
      baseUrl: '',
      apiKey: '',
      model: '',
    );
    var nameC = TextEditingController(text: p.name);
    var urlC = TextEditingController(text: p.baseUrl);
    var keyC = TextEditingController(text: p.apiKey);
    var modelC = TextEditingController(text: p.model);
    var showKey = false;
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) => AlertDialog(
          title: Text(isNew ? '新增 AI 配置' : '编辑 AI 配置'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  controller: nameC,
                  decoration: const InputDecoration(labelText: '名字'),
                ),
                TextField(
                  controller: urlC,
                  decoration: const InputDecoration(labelText: '接口地址（OpenAI兼容，如 https://…/v1）'),
                ),
                TextField(
                  controller: keyC,
                  obscureText: !showKey,
                  decoration: InputDecoration(
                    labelText: 'API Key（星号遮蔽）',
                    suffixIcon: IconButton(
                      icon: Icon(showKey ? Icons.visibility_off : Icons.visibility),
                      onPressed: () => setS(() => showKey = !showKey),
                    ),
                  ),
                ),
                TextField(
                  controller: modelC,
                  decoration: const InputDecoration(labelText: '模型'),
                ),
                const SizedBox(height: 8),
                const Text(
                  'Key 明文存本机应用私有目录（root 可读，已排除系统备份），不上传；保存后接口域名同步到抓包黑名单防自抓（不改你的黑白名单开关）。http 接口会明文送 Key，保存时会警告。',
                  style: TextStyle(fontSize: 12, color: Colors.grey),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('保存')),
          ],
        ),
      ),
    );
    if (ok != true) return;
    if (!mounted) return;
    if (!await confirmHttpIfNeeded(context, urlC.text)) return;
    p.name = nameC.text.trim().isEmpty ? 'AI' : nameC.text.trim();
    p.baseUrl = urlC.text.trim();
    p.apiKey = keyC.text.trim();
    p.model = modelC.text.trim();
    setState(() {
      if (isNew) _list.add(p!);
      _activeId ??= p!.id;
    });
    try {
      await _persist();
    } catch (_) {
      return; // _persist 已如实报错，不报已保存
    }
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已保存')));
  }

  Future<void> _test(AiProfile p) async {
    if (!await confirmHttpIfNeeded(context, p.baseUrl)) return;
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('测试连接中…')));
    try {
      var reply = await AiClient.chatStream(p, [
        {'role': 'user', 'content': '只回复：连接正常'},
      ], onDelta: (_) {});
      if (mounted) {
        showDialog(
          context: context,
          builder: (_) => AlertDialog(
            title: const Text('连接正常'),
            content: Text(_clip(reply, 300)),
            actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('好'))],
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        showDialog(
          context: context,
          builder: (_) => AlertDialog(
            title: const Text('连接失败'),
            content: Text('$e'),
            actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('好'))],
          ),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('AI 助手设置'),
        actions: [
          IconButton(
            icon: const Icon(Icons.chat_bubble_outline),
            tooltip: 'AI 聊天',
            onPressed: () => Navigator.of(context).push(MaterialPageRoute(builder: (_) => const AiChatPage())),
          ),
        ],
      ),
      bottomNavigationBar: const SafeArea(
        child: Padding(
          padding: EdgeInsets.fromLTRB(16, 4, 16, 8),
          child: Text(
            '说明：Key 明文存私有目录（root 可读，已排除备份）；安卓 17 证书透明度下，目标 API 37 的新 App、证书固定、Flutter/Dart 自带 TLS 的 App 可能抓不到明文，只能看到域名。',
            style: TextStyle(fontSize: 11, color: Colors.grey),
          ),
        ),
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _edit(),
        icon: const Icon(Icons.add),
        label: const Text('新增配置'),
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _list.isEmpty
          ? const Center(
              child: Padding(
                padding: EdgeInsets.all(24),
                child: Text('还没有 AI 配置，点右下角新增。\n支持 OpenAI 兼容接口，可填自己的接口地址+Key+模型。'),
              ),
            )
          : ListView.builder(
              padding: const EdgeInsets.all(12),
              itemCount: _list.length,
              itemBuilder: (_, i) {
                var p = _list[i];
                var active = p.id == _activeId;
                return Card(
                  child: ListTile(
                    leading: Icon(
                      active ? Icons.radio_button_checked : Icons.radio_button_unchecked,
                      color: active ? Colors.green : null,
                    ),
                    title: Text(p.name),
                    subtitle: Text('${p.baseUrl}\n模型: ${p.model}\nKey: ${p.maskedKey}'),
                    isThreeLine: true,
                    onTap: () async {
                      setState(() => _activeId = p.id);
                      try {
                        await _persist();
                      } catch (_) {}
                    },
                    trailing: PopupMenuButton<String>(
                      onSelected: (v) async {
                        if (v == 'edit') await _edit(p);
                        if (v == 'test') await _test(p);
                        if (v == 'delete') {
                          setState(() {
                            _list.removeAt(i);
                            if (_activeId == p.id) _activeId = _list.isNotEmpty ? _list.first.id : null;
                          });
                          try {
                            await _persist();
                          } catch (_) {}
                        }
                      },
                      itemBuilder: (_) => const [
                        PopupMenuItem(value: 'edit', child: Text('编辑')),
                        PopupMenuItem(value: 'test', child: Text('测试连接')),
                        PopupMenuItem(value: 'delete', child: Text('删除')),
                      ],
                    ),
                  ),
                );
              },
            ),
    );
  }
}

// ---------------- 聊天页 ----------------
class _Msg {
  String role; // user / assistant
  String text;
  String? payload; // 完整发送内容（含脱敏抓包上下文），后续提问保留上下文
  _Msg(this.role, this.text, [this.payload]);
}

class AiChatPage extends StatefulWidget {
  final String? initialContext; // 单条请求脱敏上下文
  final String? initialPrompt;
  final bool autoWriteRule; // 长按「AI 写脚本」：回复后自动弹规则全文预览，确认才写入
  final List<HttpRequest>? initialRequests; // 请求列表多选批量分析的已选请求
  final bool batchScript; // 多选「AI 写脚本」：摘要上下文生成脚本
  const AiChatPage({
    super.key,
    this.initialContext,
    this.initialPrompt,
    this.autoWriteRule = false,
    this.initialRequests,
    this.batchScript = false,
  });
  @override
  State<AiChatPage> createState() => _AiChatPageState();
}

class _AiChatPageState extends State<AiChatPage> {
  final _msgs = <_Msg>[];
  final _input = TextEditingController();
  final _scroll = ScrollController();
  AiProfile? _profile;
  bool _busy = false;
  bool _thinking = false;
  final _httpConfirmedKeys = <String>{}; // http 确认按配置（id+地址），换配置重新确认
  final _contextGate = AiContextGate(); // 仅保存用户确认预览后的脱敏上下文
  final _interceptBypass = CaptureQuestionBypass(); // 取消/不带包后同一条消息重发不再拦截

  @override
  void initState() {
    super.initState();
    _init();
  }

  Future<void> _init() async {
    AiProfile? p;
    try {
      p = await AiStore.active();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e'), duration: const Duration(seconds: 8)));
      }
      return;
    }
    if (!mounted) return;
    setState(() => _profile = p);
    if (widget.initialRequests != null && widget.initialRequests!.isNotEmpty) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _runBatch(widget.initialRequests!));
    } else if (widget.initialContext != null) {
      // 脱敏预览确认后才发送
      var prompt = widget.initialPrompt ?? '分析这条请求：接口用途、关键参数、疑似广告/追踪字段、异常点。';
      var payload = '$prompt\n\n${widget.initialContext}';
      WidgetsBinding.instance.addPostFrameCallback((_) async {
        var ok = await _previewDialog('发送前预览（已脱敏）', payload);
        if (ok && mounted) {
          _contextGate.confirmContext(widget.initialContext!, count: 1, profileId: _profile?.id);
          await _send(payload, display: widget.autoWriteRule ? 'AI 写脚本（带入长按请求）' : prompt);
          if (widget.autoWriteRule && mounted && _msgs.isNotEmpty) {
            var rule = parseRuleJson(_msgs.last.text);
            if (rule == null) {
              ScaffoldMessenger.of(context)
                  .showSnackBar(const SnackBar(content: Text('AI 回复里没解析到脚本规则 JSON，可点回复下方「写入规则」重试')));
            } else {
              await _confirmRule(rule, expectedType: 'script');
            }
          }
        }
      });
    }
  }

  Future<bool> _previewDialog(String title, String body) async {
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(
            child: SelectableText(body, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('确认发送')),
        ],
      ),
    );
    return ok == true;
  }

  void _toBottom() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scroll.hasClients) _scroll.jumpTo(_scroll.position.maxScrollExtent);
    });
  }

  Future<void> _send(String text, {String? display}) async {
    if (_busy || text.trim().isEmpty) return;
    var p = _profile ?? await AiStore.active();
    if (p == null) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('先到 AI 设置新增配置')));
        Navigator.of(context).push(MaterialPageRoute(builder: (_) => const AiSettingPage())).then((_) => _init());
      }
      return;
    }
    if (isHttpUrl(p.baseUrl) && !_httpConfirmedKeys.contains('${p.id}|${p.baseUrl}')) {
      if (!mounted) return;
      if (!await confirmHttpIfNeeded(context, p.baseUrl)) return;
      _httpConfirmedKeys.add('${p.id}|${p.baseUrl}');
    }
    // 换 AI 配置后，已确认上下文发往新接口需重确认
    if (_contextGate.needsReconfirmFor(p.id)) {
      if (!mounted) return;
      var ok = await _previewDialog(
        '换了 AI 配置，确认把已带入抓包发往新接口？',
        '${_contextGate.summary}\n新配置：${p.name}（${p.baseUrl}）\n\n${_contextGate.confirmedContext}',
      );
      if (!ok || !mounted) return;
      _contextGate.markReconfirmed(p.id);
    }
    if (!mounted) return;
    setState(() {
      _profile = p;
      _busy = true;
      _thinking = true;
      // 上下文只挂在带入那条消息上；普通追问不挂 payload，不顶掉已带入上下文
      _msgs.add(_Msg('user', display ?? text, contextPayloadFor(text, display)));
      _msgs.add(_Msg('assistant', ''));
    });
    _toBottom();
    var history = <Map<String, String>>[
      {'role': 'system', 'content': _systemPrompt},
    ];
    // 历史增量：完整上下文 payload 只保留最近一份，更早轮次只发显示文本，不每轮整包重发
    var sent = _msgs.sublist(0, _msgs.length - 1);
    var contents = selectHistoryContents(sent.map((m) => (m.role, m.text, m.payload)).toList());
    for (var i = 0; i < sent.length; i++) {
      history.add({'role': sent[i].role, 'content': contents[i]});
    }
    try {
      await AiClient.chatStream(
        p,
        history,
        onDelta: (d) {
          if (!mounted) return;
          setState(() {
            _thinking = false;
            _msgs.last.text += d;
          });
          _toBottom();
        },
        onReasoning: () {
          if (mounted && !_thinking) setState(() => _thinking = true);
        },
      );
    } catch (e) {
      if (mounted) {
        setState(() {
          _thinking = false;
          _msgs.last.text = _msgs.last.text.isEmpty ? '出错：$e' : '${_msgs.last.text}\n[出错：$e]';
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
      _toBottom();
    }
  }

  /// 带入最近请求：按域名/关键词筛选、一键全选/取消、多选，脱敏预览确认后发送。
  /// pendingQuestion 非空时（抓包类问题拦截）默认预选最近 10 条，确认后问题+上下文一起发送；
  /// 弹窗可「不带包直接发送」；取消返回 false，不发送、不留上下文（调用方标记逃生）。
  Future<bool> _bringRecent({String? pendingQuestion}) async {
    var all = AiCaptureSource.recent().reversed.toList();
    if (all.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(historyEmptyHint(0, 0))));
      return false;
    }
    var keyword = '';
    var withinMinutes = 0;
    var sendWithoutContext = false;
    var toCheckin = false;
    var selected = <HttpRequest>{if (pendingQuestion != null) ...all.take(10)};
    var selectHint = pendingQuestion != null ? '已默认预选最近 ${selected.length} 条，可一键全选/取消或改筛选' : '';
    var picked = await showDialog<List<HttpRequest>>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) {
          var idx = filterHistoryIndices(
            all.map((r) => r.requestUrl).toList(),
            all.map((r) => r.requestTime.millisecondsSinceEpoch).toList(),
            keyword: keyword,
            withinMinutes: withinMinutes,
            nowMs: DateTime.now().millisecondsSinceEpoch,
          );
          var filtered = idx.take(50).map((i) => all[i]).toList();
          return AlertDialog(
            title: const Text('带入最近请求（脱敏后发送）'),
            content: SizedBox(
              width: double.maxFinite,
              height: 420,
              child: Column(
                children: [
                  TextField(
                    decoration: const InputDecoration(hintText: '按域名/关键词筛选，如 weixin / token'),
                    onChanged: (v) => setS(() => keyword = v),
                  ),
                  Wrap(
                    spacing: 6,
                    children: [
                      for (var opt in [(0, '全部时间'), (5, '最近5分钟'), (30, '最近30分钟'), (60, '最近1小时')])
                        ChoiceChip(
                          label: Text(opt.$2, style: const TextStyle(fontSize: 11)),
                          selected: withinMinutes == opt.$1,
                          onSelected: (_) => setS(() => withinMinutes = opt.$1),
                        ),
                      for (var n in [5, 10, 20, 50])
                        ActionChip(
                          label: Text('选最近$n条', style: const TextStyle(fontSize: 11)),
                          onPressed: () => setS(() {
                            selected
                              ..clear()
                              ..addAll(filtered.take(n));
                            selectHint = '已选最近 ${selected.length} 条';
                          }),
                        ),
                      ActionChip(
                        label: const Text('一键全选', style: TextStyle(fontSize: 11)),
                        onPressed: () => setS(() {
                          var (idx, hint) = selectAllFiltered(
                            List.generate(filtered.length, (i) => i),
                            limit: aiBatchLimit,
                          );
                          selected
                            ..clear()
                            ..addAll(idx.map((i) => filtered[i]));
                          selectHint = hint;
                        }),
                      ),
                      ActionChip(
                        label: const Text('取消全选', style: TextStyle(fontSize: 11)),
                        onPressed: () => setS(() {
                          selected.clear();
                          selectHint = '已取消全选';
                        }),
                      ),
                    ],
                  ),
                  if (selectHint.isNotEmpty)
                    Align(
                      alignment: Alignment.centerLeft,
                      child: Text(selectHint, style: const TextStyle(fontSize: 11, color: Colors.orange)),
                    ),
                  const SizedBox(height: 8),
                  Expanded(
                    child: filtered.isEmpty
                        ? Center(child: Text(historyEmptyHint(all.length, 0)))
                        : ListView.builder(
                            itemCount: filtered.length,
                            itemBuilder: (_, i) {
                              var r = filtered[i];
                              return CheckboxListTile(
                                dense: true,
                                value: selected.contains(r),
                                title: Text(
                                  '${r.method.name} ${redactText(r.requestUrl)}',
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(fontSize: 12),
                                ),
                                subtitle: Text(
                                  r.response == null ? '无响应' : '响应 ${r.response!.status.code}',
                                  style: const TextStyle(fontSize: 11),
                                ),
                                onChanged: (v) => setS(() {
                                  if (v == true) {
                                    if (selected.length >= aiBatchLimit) return;
                                    selected.add(r);
                                  } else {
                                    selected.remove(r);
                                  }
                                }),
                              );
                            },
                          ),
                  ),
                  Text(
                    '已选 ${selected.length}/$aiBatchLimit，发送前脱敏预览（明示条数/域名/预计大小/截断），原值不送 AI；超 $aiBatchLimit 条或内容过大自动分批',
                    style: const TextStyle(fontSize: 11, color: Colors.grey),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('取消')),
              if (pendingQuestion != null)
                TextButton(
                  onPressed: () {
                    sendWithoutContext = true;
                    Navigator.pop(ctx);
                  },
                  child: const Text('不带包直接发送'),
                ),
              TextButton(
                onPressed: selected.isEmpty
                    ? null
                    : () {
                        toCheckin = true;
                        Navigator.pop(ctx, selected.toList());
                      },
                child: const Text('AI 写签到脚本（多包）'),
              ),
              FilledButton(
                onPressed: selected.isEmpty ? null : () => Navigator.pop(ctx, selected.toList()),
                child: const Text('带入并预览'),
              ),
            ],
          );
        },
      ),
    );
    if (sendWithoutContext && pendingQuestion != null && mounted) {
      // 逃生口：不带包直接发送，且同一条消息以后重发不再拦截、不留上下文
      _interceptBypass.markBypassed(pendingQuestion);
      var before = _msgs.length;
      await _send(pendingQuestion);
      return _msgs.length > before;
    }
    if (toCheckin && picked != null && picked.isNotEmpty && mounted) {
      openAiMultiCheckinScript(context, picked);
      return false;
    }
    if (picked == null || picked.isEmpty || !mounted) return false;
    var current = AiCaptureSource.recent();
    picked = picked.where(current.contains).toList();
    if (picked.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('所选记录已被清理，无法带入；请重新抓包或重新选择。')));
      return false;
    }
    var contextText = buildMultiRequestContext(picked);
    if (aiPayloadNeedsBatch(contextText.length, picked.length)) {
      return _runBatch(picked, question: pendingQuestion);
    }
    var scope = describeContextScope(picked.map((r) => r.requestUrl).toList(), contextText);
    var prompt = pendingQuestion ?? '分析这些抓包请求：接口用途、关键参数、token/session 字段在哪个请求哪个位置（只说字段名和位置，值已脱敏）、疑似广告/追踪字段、异常点。';
    var payload = '$prompt\n$scope\n预计发送大小: ${payloadLengthHint(contextText)} 字\n\n$contextText';
    var ok = await _previewDialog('发送前预览（已脱敏，${picked.length} 条）', payload);
    if (ok && mounted) {
      var hosts = picked.map((r) => Uri.tryParse(r.requestUrl)?.host ?? '').where((h) => h.isNotEmpty).toSet().toList();
      _contextGate.confirmContext(contextText, count: picked.length, hosts: hosts, profileId: _profile?.id);
      setState(() {});
      await _send(payload, display: pendingQuestion ?? '带入 ${picked.length} 条最近请求分析');
      return true;
    }
    return false;
  }

  /// 多选批量分析：≤50 条且内容不超阈值单批发送；超过让用户选分批/摘要。
  /// 每批脱敏预览确认后才发送，取消不留上下文；结果按全局编号对应域名。
  Future<bool> _runBatch(List<HttpRequest> requests, {String? question}) async {
    if (!mounted || requests.isEmpty) return false;
    var total = requests.length;
    var hosts = requests.map((r) => Uri.tryParse(r.requestUrl)?.host ?? '').where((h) => h.isNotEmpty).toSet().toList();

    Future<bool> sendContext(String contextText, String prompt, String display) async {
      var scope = describeContextScope(requests.map((r) => r.requestUrl).toList(), contextText);
      var payload = '$prompt\n$scope\n预计发送大小: ${payloadLengthHint(contextText)} 字\n\n$contextText';
      var ok = await _previewDialog('发送前预览（已脱敏，$total 条）', payload);
      if (!ok || !mounted) return false;
      _contextGate.confirmContext(contextText, count: total, hosts: hosts, profileId: _profile?.id);
      setState(() {});
      await _send(payload, display: display);
      return true;
    }

    if (widget.batchScript) {
      var summary = buildSummaryContext(requests);
      var sent = await sendContext(summary, _scriptPrompt, 'AI 写脚本（多选 $total 条摘要）');
      if (sent && mounted && _msgs.isNotEmpty) {
        var rule = parseRuleJson(_msgs.last.text);
        if (rule == null) {
          ScaffoldMessenger.of(context)
              .showSnackBar(const SnackBar(content: Text('AI 回复里没解析到脚本规则 JSON，可点回复下方「写入规则」重试')));
        } else {
          await _confirmRule(rule, expectedType: 'script');
        }
      }
      return sent;
    }

    var contextText = buildMultiRequestContext(requests);
    var prompt =
        question ??
        '批量分析这些抓包请求：按编号 #n/$total 对应域名逐条或分组说明接口用途、关键参数、'
            'token/session 字段位置（只说字段名和位置，值已脱敏）、疑似广告/追踪字段、异常点，最后汇总。';
    if (!aiPayloadNeedsBatch(contextText.length, total)) {
      return sendContext(contextText, prompt, question ?? 'AI 批量分析 $total 条');
    }
    // 超 50 条或内容过大：用户选分批还是摘要，不静默截断
    var ranges = batchRanges(total, batchSize: 25);
    var choice = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('已选 $total 条，内容较大'),
        content: Text(
          '完整内容约 ${contextText.length} 字。分批分析：分 ${ranges.length} 批'
          '（${ranges.map((r) => "#${r.$1 + 1}-${r.$2}").join("、")}）顺序发送，每批预览确认；'
          '摘要分析：只发编号/方法/域名路径/状态/大小（不带 body），一次发送。两种都不丢条数。',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('取消')),
          TextButton(onPressed: () => Navigator.pop(ctx, 'summary'), child: const Text('摘要分析')),
          FilledButton(onPressed: () => Navigator.pop(ctx, 'batch'), child: const Text('分批分析')),
        ],
      ),
    );
    if (choice == null || !mounted) return false;
    if (choice == 'summary') {
      return sendContext(buildSummaryContext(requests), prompt, 'AI 批量分析 $total 条（摘要）');
    }
    for (var b = 0; b < ranges.length; b++) {
      var (start, end) = ranges[b];
      var slice = requests.sublist(start, end);
      var batchCtx = buildMultiRequestContext(slice, startIndex: start, totalCount: total);
      var batchPrompt =
          '批量分析第 ${b + 1}/${ranges.length} 批（编号 #${start + 1}-#$end，共 $total 条）：'
          '按编号对应域名说明接口用途、关键参数、token/session 字段位置、疑似广告/追踪字段、异常点。'
          '${question != null ? "\n用户问题：$question" : ""}';
      var scope = describeContextScope(slice.map((r) => r.requestUrl).toList(), batchCtx);
      var payload = '$batchPrompt\n$scope\n预计发送大小: ${payloadLengthHint(batchCtx)} 字\n\n$batchCtx';
      var ok = await _previewDialog('第 ${b + 1}/${ranges.length} 批预览（已脱敏，编号 #${start + 1}-#$end）', payload);
      if (!ok || !mounted) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已取消第 ${b + 1} 批，后续批次未发送；此前已发送批次保留在对话里')));
        }
        return b > 0;
      }
      _contextGate.confirmContext(batchCtx, count: total, hosts: hosts, profileId: _profile?.id);
      setState(() {});
      await _send(payload, display: 'AI 批量分析第 ${b + 1}/${ranges.length} 批（#${start + 1}-#$end）');
      if (!mounted) return true;
    }
    setState(
      () => _msgs.add(_Msg('assistant', '批量分析完成：共 $total 条，分 ${ranges.length} 批，结果按编号 #1-#$total 对应各批域名，见上方各批回复。')),
    );
    _toBottom();
    return true;
  }

  /// 本地找 token：结果只在本机，默认遮蔽，点开才显示原值；送 AI 一律脱敏。
  Future<void> _findToken() async {
    var all = AiCaptureSource.recent().reversed.toList();
    if (all.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('当前没有已抓请求，先抓包再找 token')));
      return;
    }
    var keyword = '';
    var revealed = <int>{};
    await showDialog(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) {
          var hits = searchTokensLocal(all, keyword: keyword);
          return AlertDialog(
            title: const Text('本地找 token'),
            content: SizedBox(
              width: double.maxFinite,
              height: 460,
              child: Column(
                children: [
                  const Text(
                    '原值只在本机显示，绝不发送给 AI；带入 AI 分析时一律脱敏。默认遮蔽，点眼睛才在本机显示。',
                    style: TextStyle(fontSize: 11, color: Colors.orange),
                  ),
                  TextField(
                    decoration: const InputDecoration(hintText: '按域名/关键词筛选，如 weixin'),
                    onChanged: (v) => setS(() {
                      keyword = v;
                      revealed.clear();
                    }),
                  ),
                  const SizedBox(height: 8),
                  Expanded(
                    child: hits.isEmpty
                        ? const Center(child: Text('没找到 token/session/Authorization 等字段，换关键词或先抓目标请求'))
                        : ListView.builder(
                            itemCount: hits.length,
                            itemBuilder: (_, i) {
                              var h = hits[i];
                              var show = revealed.contains(i);
                              return ListTile(
                                dense: true,
                                title: Text('${h.hit.field} · ${h.hit.source}', style: const TextStyle(fontSize: 13)),
                                subtitle: Text(
                                  '${redactText(h.request.requestUrl)}\n${show ? h.hit.value : h.hit.masked}',
                                  style: const TextStyle(fontSize: 11),
                                ),
                                isThreeLine: true,
                                trailing: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    IconButton(
                                      icon: Icon(show ? Icons.visibility_off : Icons.visibility, size: 18),
                                      tooltip: show ? '遮蔽' : '在本机显示原值',
                                      onPressed: () => setS(() => show ? revealed.remove(i) : revealed.add(i)),
                                    ),
                                    IconButton(
                                      icon: const Icon(Icons.copy, size: 18),
                                      tooltip: '复制原值（本机）',
                                      onPressed: () async {
                                        var messenger = ScaffoldMessenger.of(context);
                                        await Clipboard.setData(ClipboardData(text: h.hit.value));
                                        {
                                          messenger.showSnackBar(
                                            const SnackBar(
                                              content: Text('已复制原值到剪贴板，其他 App 可能读取，用完请清理剪贴板'),
                                              duration: Duration(seconds: 5),
                                            ),
                                          );
                                        }
                                      },
                                    ),
                                  ],
                                ),
                              );
                            },
                          ),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('关闭')),
              FilledButton(
                onPressed: () async {
                  var hits = searchTokensLocal(all, keyword: keyword);
                  var reqs = <HttpRequest>[];
                  for (var h in hits) {
                    if (!reqs.contains(h.request)) reqs.add(h.request);
                    if (reqs.length >= 10) break;
                  }
                  Navigator.pop(ctx);
                  if (reqs.isEmpty || !mounted) return;
                  var contextText = buildMultiRequestContext(reqs);
                  var prompt = '这些请求里 token/session 字段分别在哪个请求、哪个位置？只说字段名、位置和用途，值已脱敏不要猜。';
                  var scope = describeContextScope(reqs.map((r) => r.requestUrl).toList(), contextText);
                  var payload = '$prompt\n$scope\n\n$contextText';
                  var ok = await _previewDialog('发送前预览（已脱敏，${reqs.length} 条）', payload);
                  if (ok && mounted) {
                    var hosts = reqs
                        .map((r) => Uri.tryParse(r.requestUrl)?.host ?? '')
                        .where((h) => h.isNotEmpty)
                        .toSet()
                        .toList();
                    _contextGate.confirmContext(contextText, count: reqs.length, hosts: hosts, profileId: _profile?.id);
                    setState(() {});
                    _send(payload, display: '本地找 token 后带入 AI 分析（脱敏）');
                  }
                },
                child: const Text('带入 AI 分析（脱敏）'),
              ),
            ],
          );
        },
      ),
    );
  }

  Future<void> _generateRule() async {
    if (_busy) return;
    var prompt = _contextGate.buildRulePrompt(_rulePrompt);
    if (_contextGate.hasContext) {
      var ok = await _previewDialog('生成规则发送前预览（含已确认上下文，已脱敏）', prompt);
      if (!ok || !mounted) return;
    }
    await _send(prompt, display: '生成规则');
    if (!mounted || _msgs.isEmpty) return;
    var rule = parseRuleJson(_msgs.last.text);
    if (rule == null) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('AI 回复里没解析到规则 JSON，可点回复下方「写入规则」重试')));
      return;
    }
    await _confirmRule(rule);
  }

  Future<void> _confirmRule(Map<String, dynamic> rule, {String? expectedType}) async {
    var mismatch = ruleTypeMismatchMessage(rule, expectedType);
    if (mismatch != null) {
      await showDialog(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('规则类型不符'),
          content: Text('$mismatch\n\n${describeRule(rule)}'),
          actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('知道了'))],
        ),
      );
      return;
    }
    var err = validateRuleJson(rule);
    if (err != null) {
      await showDialog(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('规则校验未通过'),
          content: Text('$err\n\n${describeRule(rule)}'),
          actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('知道了'))],
        ),
      );
      return;
    }
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('规则预览（确认后才写入）'),
        content: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(
            child: SelectableText(describeRule(rule), style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('确认写入')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      var msg = await applyRule(rule);
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('写入失败：$e')));
    }
  }

  /// 用户手动发送：明确抓包类问题且无已确认上下文时本地拦截，先带入最近请求，
  /// 脱敏预览确认后问题+上下文一起发送；弹窗可「不带包直接发送」；
  /// 取消不发送、不留上下文，问题保留在输入框，且同一条重发不再拦截。
  Future<void> _submit() async {
    var v = _input.text.trim();
    if (v.isEmpty || _busy) return;
    if (shouldInterceptCaptureQuestion(v, _contextGate.hasContext, bypassed: _interceptBypass.isBypassed(v))) {
      var sent = await _bringRecent(pendingQuestion: v);
      if (sent) {
        _input.clear();
      } else if (mounted) {
        _interceptBypass.markBypassed(v);
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('未带入抓包，问题未发送。再点一次发送将不带包直接发送；想让 AI 看包，点「带入最近请求」。')),
        );
      }
      return;
    }
    _input.clear();
    await _send(v);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(_profile == null ? 'AI 助手' : 'AI 助手 · ${_profile!.name}'),
        actions: [
          IconButton(icon: const Icon(Icons.playlist_add), tooltip: '带入最近请求', onPressed: _busy ? null : _bringRecent),
          IconButton(icon: const Icon(Icons.key), tooltip: '本地找 token', onPressed: _busy ? null : _findToken),
          IconButton(icon: const Icon(Icons.rule), tooltip: '生成规则', onPressed: _busy ? null : _generateRule),
          IconButton(
            icon: const Icon(Icons.settings),
            tooltip: 'AI 设置',
            onPressed: () =>
                Navigator.of(context)
                    .push(MaterialPageRoute(builder: (_) => const AiSettingPage()))
                    .then((_) => _init()),
          ),
          IconButton(
            icon: const Icon(Icons.delete_outline),
            tooltip: '清空',
            onPressed: _busy
                ? null
                : () => setState(() {
                    _msgs.clear();
                    _contextGate.clear();
                    _interceptBypass.clear();
                  }),
          ),
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: _msgs.isEmpty
                ? const Center(
                    child: Padding(
                      padding: EdgeInsets.all(24),
                      child: Text(
                        '直接问抓包问题即可，如「能看到刚才抓的包吗」「找一下小程序 token」：发送时会自动弹出带入最近请求（默认预选最近 10 条，可一键全选），脱敏预览确认后一起发送；不想带包可点弹窗「不带包直接发送」，取消后同一条重发也不再拦截。\n也可点输入区上方「带入最近请求 / 本地找 token」；请求列表长按 AI 菜单仅移动端，桌面端用请求详情菜单「AI 分析」。\n历史会话不保存，退出或清空即丢。安卓 17 下证书固定/Flutter 自带 TLS/目标 API 37 新 App 可能抓不到明文。',
                      ),
                    ),
                  )
                : ListView.builder(
                    controller: _scroll,
                    padding: const EdgeInsets.all(12),
                    itemCount: _msgs.length,
                    itemBuilder: (_, i) {
                      var m = _msgs[i];
                      var isUser = m.role == 'user';
                      return Align(
                        alignment: isUser ? Alignment.centerRight : Alignment.centerLeft,
                        child: Container(
                          margin: const EdgeInsets.symmetric(vertical: 4),
                          padding: const EdgeInsets.all(10),
                          constraints: BoxConstraints(maxWidth: MediaQuery.of(context).size.width * 0.86),
                          decoration: BoxDecoration(
                            color: isUser
                                ? Theme.of(context).colorScheme.primaryContainer
                                : Theme.of(context).colorScheme.surfaceContainerHighest,
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              SelectableText(
                                m.text.isEmpty ? (_thinking ? '思考中…' : '…') : m.text,
                                style: const TextStyle(fontSize: 14),
                              ),
                              if (!isUser && m.text.isNotEmpty && !_busy)
                                Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    TextButton.icon(
                                      icon: const Icon(Icons.copy, size: 16),
                                      label: const Text('复制'),
                                      onPressed: () => Clipboard.setData(ClipboardData(text: m.text)),
                                    ),
                                    TextButton.icon(
                                      icon: const Icon(Icons.rule, size: 16),
                                      label: const Text('写入规则'),
                                      onPressed: () async {
                                        var rule = parseRuleJson(m.text);
                                        if (rule == null) {
                                          ScaffoldMessenger.of(context)
                                              .showSnackBar(const SnackBar(content: Text('这条回复里没有规则 JSON')));
                                          return;
                                        }
                                        await _confirmRule(rule);
                                      },
                                    ),
                                  ],
                                ),
                            ],
                          ),
                        ),
                      );
                    },
                  ),
          ),
          SafeArea(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 6, 12, 12),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    children: [
                      OutlinedButton.icon(
                        icon: const Icon(Icons.playlist_add, size: 16),
                        label: const Text('带入最近请求'),
                        onPressed: _busy ? null : () => _bringRecent(),
                      ),
                      OutlinedButton.icon(
                        icon: const Icon(Icons.key, size: 16),
                        label: const Text('本地找 token'),
                        onPressed: _busy ? null : _findToken,
                      ),
                      if (_contextGate.hasContext)
                        InputChip(
                          label: Text(_contextGate.summary, style: const TextStyle(fontSize: 11)),
                          onDeleted: _busy ? null : () => setState(_contextGate.clear),
                        ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _input,
                          minLines: 1,
                          maxLines: 4,
                          decoration: const InputDecoration(hintText: '问 AI…', border: OutlineInputBorder()),
                          onSubmitted: (_) => _submit(),
                        ),
                      ),
                      const SizedBox(width: 8),
                      FilledButton(onPressed: _busy ? null : _submit, child: Text(_busy ? '…' : '发送')),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// 单条请求 AI 分析入口（详情菜单/列表长按调用）：带长按那条的脱敏上下文，
/// 发送前预览确认，取消不发送、不留上下文。
void openAiAnalysis(BuildContext context, HttpRequest request) {
  Navigator.of(context)
      .push(MaterialPageRoute(builder: (_) => AiChatPage(initialContext: buildRequestContext(request))));
}

const _scriptPrompt =
    '根据这条请求，生成一条 ProxyPin JS 脚本规则。只输出一个 JSON 对象，不要解释，不要代码围栏。'
    '格式：{"type":"script","name":"名称","urls":["https://api.example.com/*"],'
    '"script":"async function onResponse(context, request, response) { return response; }","reason":"理由"}。'
    'urls 只匹配这条请求的域名和路径，不要过宽；脚本不要访问 env/deviceId，不要读取或外发 token/cookie。';

/// 长按「AI 写脚本」入口：带长按那条的脱敏上下文，预览确认后发送，
/// 回复后弹脚本全文预览，确认才写入且默认禁用、手动启用、aiGenerated session 隔离。
void openAiScript(BuildContext context, HttpRequest request) {
  Navigator.of(context).push(
    MaterialPageRoute(
      builder: (_) =>
          AiChatPage(initialContext: buildRequestContext(request), initialPrompt: _scriptPrompt, autoWriteRule: true),
    ),
  );
}

/// 请求列表多选「AI 批量分析」入口：带已选请求进 AI 助手，
/// ≤50 条单批、超过或内容过大分批/摘要，脱敏预览确认后发送。
void openAiBatchAnalysis(BuildContext context, List<HttpRequest> requests) {
  if (requests.isEmpty) return;
  Navigator.of(context).push(MaterialPageRoute(builder: (_) => AiChatPage(initialRequests: List.of(requests))));
}

/// 请求列表多选「AI 写脚本」入口：已选请求摘要上下文生成脚本，默认禁用。
void openAiBatchScript(BuildContext context, List<HttpRequest> requests) {
  if (requests.isEmpty) return;
  Navigator.of(context)
      .push(MaterialPageRoute(builder: (_) => AiChatPage(initialRequests: List.of(requests), batchScript: true)));
}

// ---------------- 域名统计 / 广告过滤（v1.6.0） ----------------
const _kAllowedHosts = 'ai_allowed_hosts_v1';

Future<Set<String>> _loadAllowedHosts() async {
  var sp = await SharedPreferences.getInstance();
  return (sp.getStringList(_kAllowedHosts) ?? []).toSet();
}

Future<void> _saveAllowedHosts(Set<String> hosts) async {
  var sp = await SharedPreferences.getInstance();
  if (!await sp.setStringList(_kAllowedHosts, hosts.toList())) {
    throw '放行名单保存失败（本地存储写入未成功）';
  }
}

String _fmtBytes(int b) => b < 1024
    ? '${b}B'
    : b < 1024 * 1024
    ? '${(b / 1024).toStringAsFixed(1)}KB'
    : '${(b / 1024 / 1024).toStringAsFixed(2)}MB';

/// 域名统计页：按域名聚合次数/流量/状态，疑似广告标黄（启发式，可能误报），
/// 一键屏蔽/放行（预览确认、不改全局开关、可撤销），AI 批量判域名。
class AiDomainStatsPage extends StatefulWidget {
  const AiDomainStatsPage({super.key});
  @override
  State<AiDomainStatsPage> createState() => _AiDomainStatsPageState();
}

class _AiDomainStatsPageState extends State<AiDomainStatsPage> {
  List<DomainStat> _stats = [];
  Set<String> _allowed = {};
  Set<String> _selected = {};
  Map<String, int> _blockHits = {};
  Set<String> _blockedHosts = {};
  bool _blockGlobalEnabled = true;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  Future<void> _reload() async {
    var samples = <DomainSample>[];
    for (var r in AiCaptureSource.recent()) {
      var host = Uri.tryParse(r.requestUrl)?.host ?? '';
      var bytes = 0;
      try {
        bytes += r.bodyAsString.length;
      } catch (_) {}
      try {
        bytes += r.response?.bodyAsString.length ?? 0;
      } catch (_) {}
      samples.add(DomainSample(host, bytes, r.response?.status.code));
    }
    var m = await RequestBlockManager.instance;
    var allowed = await _loadAllowedHosts();
    if (!mounted) return;
    setState(() {
      _stats = aggregateDomains(samples);
      _allowed = allowed;
      _blockHits = Map.of(m.blockHits);
      _blockGlobalEnabled = m.enabled;
      _blockedHosts = m.list
          .map((e) => Uri.tryParse(e.url.replaceAll('*', 'x'))?.host ?? '')
          .where((h) => h.isNotEmpty)
          .toSet();
      _selected = _selected.where((h) => _stats.any((s) => s.host == h)).toSet();
    });
  }

  Future<bool> _confirm(String title, String body, String okText) async {
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(child: SelectableText(body, style: const TextStyle(fontSize: 13))),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(okText)),
        ],
      ),
    );
    return ok == true;
  }

  void _snack(String msg) {
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg), duration: const Duration(seconds: 6)));
    }
  }

  Future<void> _block(DomainStat s) async {
    var rule = blockRuleForDomain(s.host);
    var ok = await _confirm(
      '一键屏蔽预览',
      '域名: ${s.host}\n当前抓包命中: ${s.count} 条请求，流量 ${_fmtBytes(s.bytes)}\n'
          '写入规则: 屏蔽请求 ${rule['url']}\n'
          '全局屏蔽开关当前${_blockGlobalEnabled ? "开" : "关（需手动打开才生效，本操作不改开关）"}；'
          '旧规则状态不改。写入后可在本页「撤销屏蔽」。'
          '${s.adReason != null ? "\n标黄理由（启发式，可能误报）: ${s.adReason}" : ""}',
      '确认屏蔽',
    );
    if (!ok || !mounted) return;
    try {
      var msg = await applyRule(rule);
      if (_allowed.remove(s.host)) await _saveAllowedHosts(_allowed);
      _snack(msg);
    } catch (e) {
      _snack('屏蔽写入失败：$e');
    }
    await _reload();
  }

  Future<void> _unblock(String host) async {
    var m = await RequestBlockManager.instance;
    var before = m.list.length;
    m.list.removeWhere((e) => (Uri.tryParse(e.url.replaceAll('*', 'x'))?.host ?? '') == host);
    if (m.list.length == before) {
      _snack('没有找到 $host 的屏蔽规则，未改动');
      return;
    }
    try {
      await m.flushConfig();
      _snack('已撤销屏蔽：$host（拦截计数保留）');
    } catch (e) {
      _snack('撤销失败：$e');
    }
    await _reload();
  }

  Future<void> _allow(DomainStat s) async {
    var ok = await _confirm(
      '放行预览',
      '域名: ${s.host}\n效果: 移除该域名已有屏蔽规则、加入放行名单、不再标黄。\n'
          '不开启白名单模式、不改任何全局开关；其他域名规则不受影响。可在本页取消放行。',
      '确认放行',
    );
    if (!ok || !mounted) return;
    try {
      var m = await RequestBlockManager.instance;
      m.list.removeWhere((e) => (Uri.tryParse(e.url.replaceAll('*', 'x'))?.host ?? '') == s.host);
      await m.flushConfig();
      _allowed.add(s.host);
      await _saveAllowedHosts(_allowed);
      _snack('已放行：${s.host}');
    } catch (e) {
      _snack('放行失败：$e');
    }
    await _reload();
  }

  Future<void> _aiClassify() async {
    var picked = _stats.where((s) => _selected.contains(s.host)).toList();
    if (picked.isEmpty) {
      _snack('先勾选域名（可一键全选），再点 AI 判域名');
      return;
    }
    var profile = await AiStore.active();
    if (profile == null) {
      _snack('先到 AI 设置新增配置');
      return;
    }
    if (!mounted) return;
    if (!await confirmHttpIfNeeded(context, profile.baseUrl)) return;
    var payload = buildDomainClassifyPayload(picked);
    var ok = await _confirm(
      'AI 判域名发送预览（只送域名和计数）',
      '共 ${picked.length} 个域名，只含域名/次数/流量/状态分布，不含 URL 参数、token、Cookie。\n\n$payload',
      '确认发送',
    );
    if (!ok || !mounted) return;
    setState(() => _busy = true);
    String reply;
    try {
      reply = await AiClient.chatStream(profile, [
        {'role': 'system', 'content': _systemPrompt},
        {'role': 'user', 'content': payload},
      ], onDelta: (_) {});
    } catch (e) {
      if (mounted) setState(() => _busy = false);
      _snack('AI 判域名失败：$e');
      return;
    }
    if (!mounted) return;
    setState(() => _busy = false);
    var parsed = parseDomainClassify(reply);
    if (parsed.items.isEmpty) {
      _snack('AI 回复里没解析到域名分类，未写入任何规则');
      return;
    }
    var toBlock = parsed.items
        .where((e) => e.category != '正常' && picked.any((s) => s.host == e.host))
        .map((e) => e.host)
        .toSet();
    var lines = parsed.items.map((e) => '${e.host} → ${e.category}${e.reason.isEmpty ? "" : "（${e.reason}）"}').join('\n');
    var confirmBlock = await _confirm(
      'AI 分类结果预览',
      '$lines\n${parsed.dropped > 0 ? "另有 ${parsed.dropped} 条无法解析已丢弃。\n" : ""}'
          '确认后将屏蔽其中广告/统计共 ${toBlock.length} 个域名（逐条写入现有屏蔽规则，'
          '不改全局开关，可逐个撤销）；标「正常」的不动。',
      toBlock.isEmpty ? '知道了' : '确认批量屏蔽 ${toBlock.length} 个',
    );
    if (!confirmBlock || toBlock.isEmpty || !mounted) return;
    var done = 0;
    var failed = <String>[];
    for (var host in toBlock) {
      try {
        await applyRule(blockRuleForDomain(host));
        _allowed.remove(host);
        done++;
      } catch (e) {
        failed.add('$host: $e');
      }
    }
    try {
      await _saveAllowedHosts(_allowed);
    } catch (_) {}
    _snack('批量屏蔽完成：成功 $done 个${failed.isEmpty ? "" : "，失败 ${failed.length} 个：${failed.join("；")}"}');
    await _reload();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('域名统计'),
        actions: [
          IconButton(icon: const Icon(Icons.refresh), tooltip: '刷新', onPressed: _busy ? null : _reload),
        ],
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 10, 12, 4),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '请求按域名聚合；黄色=疑似广告/统计（启发式判断，可能误报，不自动屏蔽）。'
                  '屏蔽进现有请求屏蔽规则，不改全局开关，可撤销。',
                  style: TextStyle(fontSize: 12, color: Colors.grey),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  children: [
                    OutlinedButton.icon(
                      icon: const Icon(Icons.select_all, size: 16),
                      label: const Text('一键全选'),
                      onPressed: _busy
                          ? null
                          : () => setState(() => _selected = _stats.map((s) => s.host).toSet()),
                    ),
                    OutlinedButton.icon(
                      icon: const Icon(Icons.deselect, size: 16),
                      label: const Text('取消全选'),
                      onPressed: _busy ? null : () => setState(_selected.clear),
                    ),
                    FilledButton.icon(
                      icon: const Icon(Icons.auto_awesome_outlined, size: 16),
                      label: Text(_busy ? 'AI 判断中…' : 'AI 判域名（已选 ${_selected.length}）'),
                      onPressed: _busy ? null : _aiClassify,
                    ),
                  ],
                ),
              ],
            ),
          ),
          Expanded(
            child: _stats.isEmpty
                ? const Center(child: Text('当前没有已抓请求，先抓包再看域名统计。'))
                : ListView.builder(
                    padding: const EdgeInsets.all(12),
                    itemCount: _stats.length,
                    itemBuilder: (_, i) {
                      var s = _stats[i];
                      var suspect = s.adReason != null && !_allowed.contains(s.host);
                      var blocked = _blockedHosts.contains(s.host);
                      var hits = _blockHits[s.host] ?? 0;
                      return Card(
                        color: suspect ? Colors.amber.withValues(alpha: 0.18) : null,
                        child: ListTile(
                          leading: Checkbox(
                            value: _selected.contains(s.host),
                            onChanged: (v) => setState(() {
                              if (v == true) {
                                _selected.add(s.host);
                              } else {
                                _selected.remove(s.host);
                              }
                            }),
                          ),
                          title: Text(s.host, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
                          subtitle: Text(
                            '${s.count} 次 · ${_fmtBytes(s.bytes)} · ${s.statusText}'
                            '${hits > 0 ? " · 已拦截 $hits 次" : ""}'
                            '${blocked ? " · 已屏蔽" : ""}'
                            '${_allowed.contains(s.host) ? " · 已放行" : ""}'
                            '${suspect ? "\n疑似广告/统计：${s.adReason}（启发式，可能误报）" : ""}',
                            style: const TextStyle(fontSize: 12),
                          ),
                          isThreeLine: suspect,
                          trailing: PopupMenuButton<String>(
                            onSelected: (v) {
                              if (v == 'block') _block(s);
                              if (v == 'allow') _allow(s);
                              if (v == 'unblock') _unblock(s.host);
                              if (v == 'unallow') {
                                setState(() => _allowed.remove(s.host));
                                _saveAllowedHosts(_allowed).then((_) => _snack('已取消放行：${s.host}'));
                              }
                            },
                            itemBuilder: (_) => [
                              if (!blocked) const PopupMenuItem(value: 'block', child: Text('一键屏蔽')),
                              if (blocked) const PopupMenuItem(value: 'unblock', child: Text('撤销屏蔽')),
                              if (!_allowed.contains(s.host))
                                const PopupMenuItem(value: 'allow', child: Text('放行（不标黄）')),
                              if (_allowed.contains(s.host))
                                const PopupMenuItem(value: 'unallow', child: Text('取消放行')),
                            ],
                          ),
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

/// 域名统计入口（工具箱「域名统计」调用）。
void openAiDomainStats(BuildContext context) {
  Navigator.of(context).push(MaterialPageRoute(builder: (_) => const AiDomainStatsPage()));
}

// ---------------- AI 写青龙签到脚本（v1.6.0） ----------------
/// 长按「AI 写签到脚本」入口：脱敏结构预览确认才发送，
/// AI 返回 Python 全文预览（不截断），确认才复制/分享/导出，不自动执行。
void openAiCheckinScript(BuildContext context, HttpRequest request) {
  Navigator.of(context).push(MaterialPageRoute(builder: (_) => AiCheckinPage(request: request)));
}

class AiCheckinPage extends StatefulWidget {
  final HttpRequest request;
  const AiCheckinPage({super.key, required this.request});
  @override
  State<AiCheckinPage> createState() => _AiCheckinPageState();
}

class _AiCheckinPageState extends State<AiCheckinPage> {
  bool _busy = false;
  String _script = '';
  List<String> _problems = [];

  String get _host => Uri.tryParse(widget.request.requestUrl)?.host ?? '';
  Map<String, String> get _credEnvs {
    var headers = <String, String>{};
    widget.request.headers.forEach((k, v) => headers[k] = v.join(', '));
    var body = '';
    try { body = widget.request.bodyAsString; } catch (_) {}
    return collectCheckinCredentialEnvs(url: widget.request.requestUrl, headers: headers, body: body);
  }
  CheckinEndpointKind get _kind =>
      classifyCheckinEndpoint(widget.request.method.name, widget.request.requestUrl);
  String get _envList => _credEnvs.entries.map((e) => '${e.key} -> ${e.value}').join('、');

  String _structure() {
    var headers = <String, String>{};
    widget.request.headers.forEach((k, v) => headers[k] = v.join(', '));
    var body = '';
    try {
      body = widget.request.bodyAsString;
    } catch (_) {}
    return buildCheckinStructure(
      method: widget.request.method.name,
      url: widget.request.requestUrl,
      headers: headers,
      body: body,
    );
  }

  Future<void> _generate() async {
    var profile = await AiStore.active();
    if (profile == null) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('先到 AI 设置新增配置')));
      }
      return;
    }
    if (!mounted) return;
    if (!await confirmHttpIfNeeded(context, profile.baseUrl)) return;
    var payload = buildCheckinPrompt(_structure(), _host, credentialEnvs: _credEnvs, kind: _kind);
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('发送前预览（已脱敏，预览=实发）'),
        content: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(
            child: SelectableText(
              '只送方法/域名/路径/参数名/头名，凭证原值绝不发送。\n'
              '接口类型：${checkinKindLabel(_kind)}${_kind == CheckinEndpointKind.query ? '\n⚠ $checkinQueryOnlyWarning' : ''}\n'
              '凭证字段环境变量占位：$_envList，需你自己去青龙面板填写。\n\n$payload',
              style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
            ),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('确认发送')),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    setState(() {
      _busy = true;
      _script = '';
      _problems = [];
    });
    try {
      var cleaned = await generateScriptWithContinuation(profile, payload,
          onDelta: (d) { if (mounted) setState(() => _script += d); });
      if (!mounted) return;
      setState(() {
        _script = cleaned;
        _problems = validateCheckinScript(cleaned, _host,
            credentialEnvs: _credEnvs, queryOnly: _kind == CheckinEndpointKind.query);
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('生成失败：$e'), duration: const Duration(seconds: 8)));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportPy() async {
    if (_problems.isNotEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('脚本校验未通过，已拒绝导出：${_problems.join("；")}'), duration: const Duration(seconds: 8)),
      );
      return;
    }
    try {
      var name = '${_host.replaceAll(RegExp(r"[^a-zA-Z0-9]"), "_")}_checkin.py';
      var file = File('${Directory.systemTemp.path}/$name');
      await file.writeAsString(_script);
      await SharePlus.instance.share(ShareParams(files: [XFile(file.path)], text: '青龙签到脚本（凭证需在青龙填环境变量：${_credEnvs.values.toSet().join("、")}）'));
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('导出失败：$e'), duration: const Duration(seconds: 8)));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('AI 写签到脚本（青龙 Python）')),
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              '站点: $_host\n接口类型: ${checkinKindLabel(_kind)}${_kind == CheckinEndpointKind.query ? '\n⚠ $checkinQueryOnlyWarning' : ''}\n'
              '凭证字段环境变量占位: $_envList（生成后去青龙面板「环境变量」里填，脚本里不含真实凭证）\n'
              'AI 生成内容按不可信处理：全文预览确认后才复制/导出，本应用不自动执行脚本。',
              style: const TextStyle(fontSize: 13),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              children: [
                FilledButton.icon(
                  icon: const Icon(Icons.auto_awesome_outlined, size: 16),
                  label: Text(_busy ? '生成中…' : (_script.isEmpty ? '预览脱敏结构并生成' : '重新生成')),
                  onPressed: _busy ? null : _generate,
                ),
                OutlinedButton.icon(
                  icon: const Icon(Icons.copy, size: 16),
                  label: const Text('复制脚本'),
                  onPressed: _script.isEmpty || _busy
                      ? null
                      : () async {
                          if (_problems.isNotEmpty) {
                            ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                                content: Text('脚本校验未通过，已拒绝复制：${_problems.join("；")}'),
                                duration: const Duration(seconds: 8)));
                            return;
                          }
                          await Clipboard.setData(ClipboardData(text: _script));
                          if (mounted) {
                            ScaffoldMessenger.of(context)
                                .showSnackBar(const SnackBar(content: Text('已复制，粘贴到青龙脚本后填环境变量')));
                          }
                        },
                ),
                OutlinedButton.icon(
                  icon: const Icon(Icons.share_outlined, size: 16),
                  label: const Text('导出 .py / 分享'),
                  onPressed: _script.isEmpty || _busy ? null : _exportPy,
                ),
              ],
            ),
            if (_problems.isNotEmpty) ...[
              const SizedBox(height: 10),
              Text('⚠ 校验未通过（拒绝导出）：\n${_problems.join("\n")}',
                  style: const TextStyle(fontSize: 13, color: Colors.red)),
            ],
            const SizedBox(height: 10),
            Expanded(
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  border: Border.all(color: Theme.of(context).dividerColor),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: SingleChildScrollView(
                  child: SelectableText(
                    _script.isEmpty ? '还没有生成。点「预览脱敏结构并生成」，确认预览后才发送给 AI。' : _script,
                    style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// ---------------- AI 写签到脚本：多包联合（v1.6.1） ----------------
/// 多选入口：按时间顺序组成步骤，上限 20 条超限明示。
void openAiMultiCheckinScript(BuildContext context, List<HttpRequest> requests) {
  if (requests.isEmpty) {
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('先勾选要组合成签到脚本的请求')));
    return;
  }
  Navigator.of(context).push(MaterialPageRoute(builder: (_) => AiMultiCheckinPage(requests: requests)));
}

class AiMultiCheckinPage extends StatefulWidget {
  final List<HttpRequest> requests;
  const AiMultiCheckinPage({super.key, required this.requests});
  @override
  State<AiMultiCheckinPage> createState() => _AiMultiCheckinPageState();
}

class _AiMultiCheckinPageState extends State<AiMultiCheckinPage> {
  late List<CheckinStep> _steps;
  String _limitHint = '';
  bool _continueOnError = true;
  bool _busy = false;
  String _script = '';
  List<String> _problems = [];

  String get _host => _steps.isEmpty ? '' : _steps.first.host;
  Map<String, String> get _credEnvs => collectMultiCheckinCredentialEnvs(_steps);
  bool get _hasAction => checkinStepsHaveAction(_steps);
  String get _envList => _credEnvs.entries.map((e) => '${e.key} -> ${e.value}').join('、');

  @override
  void initState() {
    super.initState();
    var raw = <CheckinStep>[];
    var sorted = List<HttpRequest>.of(widget.requests)
      ..sort((a, b) => a.requestTime.compareTo(b.requestTime));
    for (var i = 0; i < sorted.length; i++) {
      var r = sorted[i];
      var headers = <String, String>{};
      r.headers.forEach((k, v) => headers[k] = v.join(', '));
      var body = '';
      var respBody = '';
      try { body = r.bodyAsString; } catch (_) {}
      try { respBody = r.response?.bodyAsString ?? ''; } catch (_) {}
      raw.add(CheckinStep(
        name: i == 0 ? '签到' : '做任务$i',
        method: r.method.name,
        url: r.requestUrl,
        headers: headers,
        body: body,
        responseStatus: r.response?.status.code,
        responseBody: respBody,
        timeMs: r.requestTime.millisecondsSinceEpoch,
      ));
    }
    var (steps, hint) = prepareCheckinSteps(raw);
    _steps = steps;
    _limitHint = hint;
  }

  Future<void> _generate() async {
    if (_steps.isEmpty) return;
    var profile = await AiStore.active();
    if (profile == null) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('先到 AI 设置新增配置')));
      return;
    }
    if (!mounted) return;
    if (!await confirmHttpIfNeeded(context, profile.baseUrl)) return;
    var payload = buildMultiCheckinPrompt(_steps, _host, continueOnError: _continueOnError);
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('发送前预览（${_steps.length} 步，已脱敏，预览=实发）'),
        content: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(
            child: SelectableText(
              '逐步只送方法/域名/路径/参数名/头名和响应结构，凭证原值绝不发送。\n'
              '${_hasAction ? '' : '⚠ $checkinQueryOnlyWarning\n'}'
              '凭证字段环境变量占位：$_envList，需你自己去青龙面板填写。\n\n$payload',
              style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
            ),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('确认发送')),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    setState(() { _busy = true; _script = ''; _problems = []; });
    try {
      var cleaned = await generateScriptWithContinuation(profile, payload,
          onDelta: (d) { if (mounted) setState(() => _script += d); });
      if (!mounted) return;
      setState(() { _script = cleaned; _problems = validateCheckinScript(cleaned, _host, credentialEnvs: _credEnvs, queryOnly: !_hasAction); });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('生成失败：$e'), duration: const Duration(seconds: 8)));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportPy() async {
    if (_problems.isNotEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('脚本校验未通过，已拒绝导出：${_problems.join("；")}'), duration: const Duration(seconds: 8)));
      return;
    }
    try {
      var name = '${_host.replaceAll(RegExp(r"[^a-zA-Z0-9]"), "_")}_checkin_tasks.py';
      var file = File('${Directory.systemTemp.path}/$name');
      await file.writeAsString(_script);
      await SharePlus.instance.share(ShareParams(files: [XFile(file.path)], text: '青龙签到任务脚本（凭证需在青龙填环境变量：${_credEnvs.values.toSet().join("、")}）'));
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('导出失败：$e'), duration: const Duration(seconds: 8)));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('AI 写签到脚本（多包，青龙 Python）')),
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(
            '站点: $_host\n${_hasAction ? '' : '⚠ $checkinQueryOnlyWarning\n'}'
            '凭证字段环境变量占位: $_envList（去青龙面板填，脚本不含真实凭证）\n'
            '步骤按时间顺序，可改名/上下移/删除；AI 生成内容全文预览确认后才复制/导出，不自动执行。',
            style: const TextStyle(fontSize: 13),
          ),
          if (_limitHint.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text('⚠ $_limitHint', style: const TextStyle(fontSize: 13, color: Colors.orange)),
            ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('单步失败继续后续步', style: TextStyle(fontSize: 14)),
            subtitle: const Text('关=一步失败就停；脚本顶部 CONTINUE_ON_ERROR 可改', style: TextStyle(fontSize: 12)),
            value: _continueOnError,
            onChanged: (v) => setState(() => _continueOnError = v),
          ),
          Expanded(
            flex: 2,
            child: ListView.builder(
              itemCount: _steps.length,
              itemBuilder: (_, i) {
                var s = _steps[i];
                return Card(
                  child: ListTile(
                    leading: CircleAvatar(child: Text('${i + 1}')),
                    title: TextFormField(
                      initialValue: s.name,
                      decoration: const InputDecoration(isDense: true, border: InputBorder.none),
                      onChanged: (v) => s.name = v.trim().isEmpty ? '步骤${i + 1}' : v.trim(),
                    ),
                    subtitle: Text('${s.method} ${redactText(s.url)}', maxLines: 2, overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 11)),
                    trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                      IconButton(
                        icon: const Icon(Icons.arrow_upward, size: 18),
                        tooltip: '上移',
                        onPressed: i == 0 ? null : () => setState(() { var t = _steps[i - 1]; _steps[i - 1] = _steps[i]; _steps[i] = t; }),
                      ),
                      IconButton(
                        icon: const Icon(Icons.arrow_downward, size: 18),
                        tooltip: '下移',
                        onPressed: i == _steps.length - 1
                            ? null
                            : () => setState(() { var t = _steps[i + 1]; _steps[i + 1] = _steps[i]; _steps[i] = t; }),
                      ),
                      IconButton(
                        icon: const Icon(Icons.delete_outline, size: 18),
                        tooltip: '删步',
                        onPressed: () => setState(() => _steps.removeAt(i)),
                      ),
                    ]),
                  ),
                );
              },
            ),
          ),
          Wrap(spacing: 8, children: [
            FilledButton.icon(
              icon: const Icon(Icons.auto_awesome_outlined, size: 16),
              label: Text(_busy ? '生成中…' : (_script.isEmpty ? '预览脱敏结构并生成' : '重新生成')),
              onPressed: _busy || _steps.isEmpty ? null : _generate,
            ),
            OutlinedButton.icon(
              icon: const Icon(Icons.copy, size: 16),
              label: const Text('复制脚本'),
              onPressed: _script.isEmpty || _busy
                  ? null
                  : () async {
                      if (_problems.isNotEmpty) {
                        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                            content: Text('脚本校验未通过，已拒绝复制：${_problems.join("；")}'),
                            duration: const Duration(seconds: 8)));
                        return;
                      }
                      await Clipboard.setData(ClipboardData(text: _script));
                      if (mounted) {
                        ScaffoldMessenger.of(context)
                            .showSnackBar(const SnackBar(content: Text('已复制，粘贴到青龙脚本后填环境变量')));
                      }
                    },
            ),
            OutlinedButton.icon(
              icon: const Icon(Icons.share_outlined, size: 16),
              label: const Text('导出 .py / 分享'),
              onPressed: _script.isEmpty || _busy ? null : _exportPy,
            ),
          ]),
          if (_problems.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text('⚠ 校验未通过（拒绝导出）：\n${_problems.join("\n")}',
                style: const TextStyle(fontSize: 13, color: Colors.red)),
          ],
          const SizedBox(height: 8),
          Expanded(
            flex: 3,
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                border: Border.all(color: Theme.of(context).dividerColor),
                borderRadius: BorderRadius.circular(8),
              ),
              child: SingleChildScrollView(
                child: SelectableText(
                  _script.isEmpty ? '还没有生成。确认步骤顺序后点「预览脱敏结构并生成」，预览确认后才发送给 AI。' : _script,
                  style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                ),
              ),
            ),
          ),
        ]),
      ),
    );
  }
}

// ---------------- AI 自然语言过滤包（v1.6.2） ----------------
class AiFilterOutcome {
  final Set<int> keepIndices; // 相对传入列表的 0-based 下标
  final String instruction;
  final AiFilterResult result;
  const AiFilterOutcome(this.keepIndices, this.instruction, this.result);
}

const aiFilterExamples = [
  '过滤那些看起来没有用的包，只留有用的接口请求',
  '只留接口请求，隐藏图片/静态资源/广告统计',
  '只看失败的请求（4xx/5xx/无响应）',
  '只留这个域名：',
];

String _filterSummaryOf(HttpRequest r, int index, int total) {
  var reqSize = 0, respSize = 0;
  try {
    reqSize = r.bodyAsString.length;
  } catch (_) {}
  try {
    respSize = r.response?.bodyAsString.length ?? 0;
  } catch (_) {}
  return filterSummaryLine(
    index: index,
    total: total,
    method: r.method.name,
    url: r.requestUrl,
    statusCode: r.response?.status.code,
    responseContentType: r.response?.headers.contentType,
    requestBodySize: reqSize,
    responseBodySize: respSize,
  );
}

/// AI 过滤入口：输入指令 → 脱敏摘要预览=实发确认 → 分批（每批50）发送 →
/// 结果预览（保留/隐藏/理由/丢弃计数）确认才返回；取消/失败返回 null，列表不变。
Future<AiFilterOutcome?> openAiFilterDialog(BuildContext context, List<HttpRequest> requests) async {
  if (requests.isEmpty) {
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('当前列表没有请求，先抓包再用 AI 过滤')));
    return null;
  }
  final controller = TextEditingController();
  final instruction = await showDialog<String>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setLocal) => AlertDialog(
        title: const Text('AI 过滤'),
        content: SizedBox(
          width: double.maxFinite,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('用一句话说想留什么、过滤什么。当前可见 ${requests.length} 条，只发脱敏摘要（编号/方法/域名/路径/状态/类型/大小），不发 token/Cookie/参数值。'),
              const SizedBox(height: 10),
              TextField(
                controller: controller,
                autofocus: true,
                minLines: 2,
                maxLines: 4,
                decoration: const InputDecoration(
                  hintText: '例如：过滤那些看起来没有用的包',
                  border: OutlineInputBorder(),
                ),
                onChanged: (_) => setLocal(() {}),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (var e in aiFilterExamples)
                    ActionChip(
                      label: Text(e, style: const TextStyle(fontSize: 12)),
                      onPressed: () => setLocal(() {
                        controller.text = e;
                        controller.selection = TextSelection.collapsed(offset: e.length);
                      }),
                    ),
                ],
              ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('取消')),
          FilledButton(
            onPressed: controller.text.trim().isEmpty ? null : () => Navigator.pop(ctx, controller.text.trim()),
            child: const Text('下一步：预览发送内容'),
          ),
        ],
      ),
    ),
  );
  if (instruction == null || instruction.isEmpty || !context.mounted) return null;

  // 分批 payload（每批 50，不静默截断）；预览展示的即逐批实发内容
  final total = requests.length;
  final ranges = batchRanges(total, batchSize: aiBatchLimit);
  final payloads = <String>[
    for (var (start, end) in ranges)
      buildAiFilterPrompt(
        instruction,
        [for (var i = start; i < end; i++) _filterSummaryOf(requests[i], i, total)],
        total: total,
      ),
  ];
  final previewText = [
    '指令：$instruction',
    '共 $total 条，分 ${ranges.length} 批发送（每批最多 $aiBatchLimit 条）。以下为逐批实发内容，已脱敏：',
    for (var b = 0; b < payloads.length; b++) '\n===== 第 ${b + 1}/${ranges.length} 批 =====\n${payloads[b]}',
  ].join('\n');
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text('发送前预览（已脱敏，$total 条）'),
      content: SizedBox(
        width: double.maxFinite,
        child: SingleChildScrollView(
          child: SelectableText(previewText, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
        FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('确认发送')),
      ],
    ),
  );
  if (confirmed != true || !context.mounted) return null;

  AiProfile? profile;
  try {
    profile = await AiStore.active();
  } catch (e) {
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e'), duration: const Duration(seconds: 8)));
    }
    return null;
  }
  if (profile == null) {
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('先到 AI 设置新增配置，列表未改变')));
      Navigator.of(context).push(MaterialPageRoute(builder: (_) => const AiSettingPage()));
    }
    return null;
  }
  if (isHttpUrl(profile.baseUrl)) {
    if (!context.mounted || !await confirmHttpIfNeeded(context, profile.baseUrl)) return null;
  }
  if (!context.mounted) return null;

  final progress = ValueNotifier<String>('AI 过滤中：第 1/${ranges.length} 批…');
  showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => AlertDialog(
      title: const Text('AI 过滤'),
      content: Row(
        children: [
          const CircularProgressIndicator(),
          const SizedBox(width: 16),
          Expanded(child: ValueListenableBuilder<String>(valueListenable: progress, builder: (_, v, _) => Text(v))),
        ],
      ),
    ),
  );
  final parts = <AiFilterResult>[];
  String? failure;
  for (var b = 0; b < ranges.length; b++) {
    progress.value = 'AI 过滤中：第 ${b + 1}/${ranges.length} 批（#${ranges[b].$1 + 1}-#${ranges[b].$2}）…';
    try {
      final buf = StringBuffer();
      await AiClient.chatStream(
        profile,
        [
          {'role': 'system', 'content': '你是抓包过滤助手，只按要求输出 JSON，不解释。'},
          {'role': 'user', 'content': payloads[b]},
        ],
        onDelta: buf.write,
      );
      final part = parseAiFilterResult(buf.toString(), batchStart: ranges[b].$1, batchCount: ranges[b].$2 - ranges[b].$1);
      if (!part.ok) {
        failure = '第 ${b + 1} 批：${part.error}';
        break;
      }
      parts.add(part);
    } catch (e) {
      failure = '第 ${b + 1} 批 AI 请求失败，列表未改变：$e';
      break;
    }
  }
  if (context.mounted) Navigator.of(context, rootNavigator: true).pop(); // 关进度框
  progress.dispose();
  if (failure != null) {
    if (context.mounted) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(failure), duration: const Duration(seconds: 8)));
    }
    return null;
  }
  final merged = mergeAiFilterResults(parts);
  if (!merged.ok) {
    if (context.mounted) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('${merged.error}'), duration: const Duration(seconds: 8)));
    }
    return null;
  }

  // 结果预览：确认才应用；过滤只隐藏显示，不删数据
  final keepLines = merged.keep.toList()..sort();
  final resultText = StringBuffer()
    ..writeln('指令：$instruction')
    ..writeln('保留 ${merged.keep.length} 条 / 隐藏 ${merged.hide.length} 条（共 $total 条）')
    ..writeln('未判定默认保留 ${merged.unjudged} 条；丢弃未知编号 ${merged.droppedUnknown}、重复 ${merged.droppedDuplicate}、冲突 ${merged.droppedConflict}')
    ..writeln('保留理由：${merged.keepReason.isEmpty ? "（AI 未给）" : merged.keepReason}')
    ..writeln('隐藏理由：${merged.hideReason.isEmpty ? "（AI 未给）" : merged.hideReason}')
    ..writeln('\n保留条目：')
    ..writeln(keepLines.isEmpty ? '（无）' : keepLines.map((i) => _filterSummaryOf(requests[i], i, total)).join('\n'))
    ..writeln('\n应用后只是隐藏显示，不删数据；点「清除过滤」恢复全部。');
  if (!context.mounted) return null;
  final apply = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text('AI 过滤结果：保留 ${merged.keep.length} / 隐藏 ${merged.hide.length}'),
      content: SizedBox(
        width: double.maxFinite,
        child: SingleChildScrollView(
          child: SelectableText(resultText.toString(), style: const TextStyle(fontSize: 12)),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消，不应用')),
        FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('应用过滤')),
      ],
    ),
  );
  if (apply != true) return null;
  return AiFilterOutcome(merged.keep, instruction, merged);
}

// ---------------- AI 一键分析：自由指令+多包上下文（v1.6.4） ----------------
/// 入口：请求页只有一个带文字「AI 一键分析」按钮，点开自由输入指令（无预设选项），
/// 自动带当前抓包（本地预筛+脱敏结构，上限 50 分批）按指令分流：
/// 生成签到脚本走分类总结→勾选确认→生成校验；广告走域名分类→勾选确认→屏蔽规则；
/// 其余在应用内直接回答总结。缺动作包不硬生成，屏蔽默认不自动执行。
void openAiOneTapAnalysis(BuildContext context, List<HttpRequest> requests) {
  if (requests.isEmpty) {
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('当前列表没有请求，先抓包再用 AI 一键分析')));
    return;
  }
  Navigator.of(context).push(MaterialPageRoute(builder: (_) => AiAutoCheckinPage(requests: requests)));
}

class AiAutoCheckinPage extends StatefulWidget {
  final List<HttpRequest> requests; // 列表顺序（新到旧）
  const AiAutoCheckinPage({super.key, required this.requests});
  @override
  State<AiAutoCheckinPage> createState() => _AiAutoCheckinPageState();
}

class _AiAutoCheckinPageState extends State<AiAutoCheckinPage> {
  final _instructionController = TextEditingController();
  final _domainController = TextEditingController();
  OneTapIntent? _intent;
  String _answer = '';
  List<DomainStat> _adStats = [];
  List<({String host, String category, String reason})> _adItems = [];
  Set<String> _adSelected = {};
  int _adDropped = 0;
  late AutoCheckinPrefilter _prefilter;
  Map<int, AutoCheckinJudgement> _judgements = {};
  String _aiSummary = '';
  String _aiFlow = '';
  bool _analyzed = false;
  bool _busy = false;
  String _busyText = '';
  Set<int> _selected = {};
  String _script = '';
  List<String> _problems = [];

  List<CaptureSample> get _samples => [
        for (var r in widget.requests)
          CaptureSample(
            method: r.method.name,
            url: r.requestUrl,
            headers: () {
              var h = <String, String>{};
              r.headers.forEach((k, v) => h[k] = v.join(', '));
              return h;
            }(),
            body: () {
              try {
                return r.bodyAsString;
              } catch (_) {
                return '';
              }
            }(),
            responseStatus: r.response?.status.code,
            responseBody: () {
              try {
                return r.response?.bodyAsString ?? '';
              } catch (_) {
                return '';
              }
            }(),
            responseContentType: r.response?.headers.contentType,
            timeMs: r.requestTime.millisecondsSinceEpoch,
          ),
      ];

  @override
  void initState() {
    super.initState();
    _runPrefilter();
  }

  @override
  void dispose() {
    _instructionController.dispose();
    _domainController.dispose();
    super.dispose();
  }

  void _runPrefilter() {
    _prefilter = prefilterAutoCheckin(_samples, domainFilter: _domainController.text);
    _judgements = {};
    _aiSummary = '';
    _aiFlow = '';
    _analyzed = false;
    _script = '';
    _problems = [];
    _selected = {
      for (var i = 0; i < _prefilter.candidates.length; i++)
        if (localAutoCategory(_prefilter.candidates[i]) != AutoCheckinCategory.noise) i,
    };
  }

  bool get _hasAction => autoCheckinHasAction(_prefilter.candidates, _judgements);
  List<CheckinStep> get _steps =>
      assembleAutoCheckinSteps(_prefilter.candidates, _judgements, selected: _selected);
  String get _host => _prefilter.mainHost;
  Map<String, String> get _credEnvs => collectMultiCheckinCredentialEnvs(_steps);
  String get _envList => _credEnvs.entries.map((e) => '${e.key} -> ${e.value}').join('、');

  Future<bool> _previewConfirm(String title, String text, String confirmLabel) async {
    var ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(
            child: SelectableText(text, style: const TextStyle(fontSize: 12, fontFamily: 'monospace')),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(confirmLabel)),
        ],
      ),
    );
    return ok == true;
  }

  Future<AiProfile?> _profileOrHint() async {
    AiProfile? profile;
    try {
      profile = await AiStore.active();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e'), duration: const Duration(seconds: 8)));
      }
      return null;
    }
    if (profile == null) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('先到 AI 设置新增配置')));
        Navigator.of(context).push(MaterialPageRoute(builder: (_) => const AiSettingPage()));
      }
      return null;
    }
    if (!mounted) return null;
    if (!await confirmHttpIfNeeded(context, profile.baseUrl)) return null;
    return profile;
  }

  Future<void> _analyze() async {
    var candidates = _prefilter.candidates;
    if (candidates.isEmpty) return;
    var profile = await _profileOrHint();
    if (profile == null || !mounted) return;
    var ranges = batchRanges(candidates.length, batchSize: autoCheckinBatchSize);
    var payloads = <String>[
      for (var (start, end) in ranges)
        buildAutoCheckinClassifyPrompt(
          candidates.sublist(start, end),
          startIndex: start,
          totalCandidates: candidates.length,
          mainHost: _host,
        ),
    ];
    var preview = [
      '本地预筛：最近 ${_prefilter.takenCount} 条，去噪声 ${_prefilter.noiseCount} 条，'
          '聚合 ${candidates.length} 类候选，主域名 $_host。',
      if (_prefilter.hint.isNotEmpty) _prefilter.hint,
      '分 ${ranges.length} 批送 AI 分类（每批最多 $autoCheckinBatchSize 类）。'
          '只送脱敏结构（方法/域名/路径/参数名/头名），凭证原值绝不发送。以下为逐批实发内容：',
      for (var b = 0; b < payloads.length; b++) '\n===== 第 ${b + 1}/${ranges.length} 批 =====\n${payloads[b]}',
    ].join('\n');
    if (!await _previewConfirm('发送前预览（已脱敏，预览=实发）', preview, '确认发送分析')) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _busyText = 'AI 分析中：第 1/${ranges.length} 批…';
    });
    var parts = <AutoCheckinClassifyResult>[];
    String? failure;
    for (var b = 0; b < ranges.length; b++) {
      if (mounted) setState(() => _busyText = 'AI 分析中：第 ${b + 1}/${ranges.length} 批…');
      try {
        var buf = StringBuffer();
        await AiClient.chatStream(profile, [
          {'role': 'system', 'content': '你是抓包签到流程分析助手，只按要求输出 JSON，不解释。'},
          {'role': 'user', 'content': payloads[b]},
        ], onDelta: buf.write);
        var part = parseAutoCheckinClassify(buf.toString(),
            batchStart: ranges[b].$1, batchCount: ranges[b].$2 - ranges[b].$1);
        if (!part.ok) {
          failure = '第 ${b + 1} 批：${part.error}';
          break;
        }
        parts.add(part);
      } catch (e) {
        failure = '第 ${b + 1} 批 AI 请求失败：$e';
        break;
      }
    }
    if (!mounted) return;
    setState(() => _busy = false);
    if (failure != null) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(failure), duration: const Duration(seconds: 8)));
      return;
    }
    var merged = mergeAutoCheckinClassify(parts);
    if (!merged.ok) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('${merged.error}'), duration: const Duration(seconds: 8)));
      return;
    }
    setState(() {
      _judgements = merged.judgements;
      _aiSummary = merged.summary;
      _aiFlow = merged.flow;
      _analyzed = true;
      _script = '';
      _problems = [];
      _selected = {
        for (var i = 0; i < candidates.length; i++)
          if (effectiveAutoCategory(candidates[i], i, _judgements) != AutoCheckinCategory.noise) i,
      };
    });
  }

  Future<void> _generate() async {
    var steps = _steps;
    if (steps.isEmpty) return;
    if (!_hasAction || !checkinStepsHaveAction(steps)) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('缺签到动作包，不能生成签到脚本。请补抓点「签到」那一下的包后再分析。'),
          duration: Duration(seconds: 8)));
      return;
    }
    var profile = await _profileOrHint();
    if (profile == null || !mounted) return;
    var payload = buildMultiCheckinPrompt(steps, _host);
    var preview = '按自动总结组装 ${steps.length} 步：${steps.map((s) => s.name).join(" → ")}\n'
        '凭证字段环境变量占位：$_envList，需你自己去青龙面板填写，凭证原值绝不发送。'
        '若生成截断将自动续写补全（只发已生成脚本部分），校验不过拒绝导出。\n\n$payload';
    if (!await _previewConfirm('发送前预览（已脱敏，预览=实发）', preview, '确认发送生成')) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _busyText = '生成脚本中…';
      _script = '';
      _problems = [];
    });
    try {
      var cleaned = await generateScriptWithContinuation(profile, payload,
          onDelta: (d) { if (mounted) setState(() => _script += d); },
          onStatus: (t) { if (mounted) setState(() => _busyText = t); });
      if (!mounted) return;
      setState(() {
        _script = cleaned;
        _problems = validateCheckinScript(cleaned, _host, credentialEnvs: _credEnvs);
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('生成失败：$e'), duration: const Duration(seconds: 8)));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportPy() async {
    if (_problems.isNotEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text('脚本校验未通过，已拒绝导出：${_problems.join("；")}'),
          duration: const Duration(seconds: 8)));
      return;
    }
    try {
      var name = '${_host.replaceAll(RegExp(r"[^a-zA-Z0-9]"), "_")}_checkin_auto.py';
      var file = File('${Directory.systemTemp.path}/$name');
      await file.writeAsString(_script);
      await SharePlus.instance.share(ShareParams(
          files: [XFile(file.path)],
          text: '青龙签到脚本（凭证需在青龙填环境变量：${_credEnvs.values.toSet().join("、")}）'));
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('导出失败：$e'), duration: const Duration(seconds: 8)));
      }
    }
  }

  /// 自由指令提交：按文字分流。签到脚本先做分类分析，广告做域名分类，其余直接问答。
  Future<void> _submitInstruction() async {
    var instruction = _instructionController.text.trim();
    if (instruction.isEmpty || _busy) return;
    var intent = classifyOneTapIntent(instruction);
    setState(() {
      _intent = intent;
      _answer = '';
      _adItems = [];
      _adSelected = {};
    });
    switch (intent) {
      case OneTapIntent.checkinScript:
        await _analyze();
      case OneTapIntent.adDomains:
        await _runAdAnalysis();
      case OneTapIntent.general:
        await _runGeneral(instruction);
    }
  }

  Future<void> _runGeneral(String instruction) async {
    var candidates = _prefilter.candidates;
    if (candidates.isEmpty) return;
    var profile = await _profileOrHint();
    if (profile == null || !mounted) return;
    var ranges = batchRanges(candidates.length, batchSize: autoCheckinBatchSize);
    var payloads = <String>[
      for (var (start, end) in ranges)
        buildOneTapGeneralPrompt(
          instruction,
          candidates.sublist(start, end),
          startIndex: start,
          totalCandidates: candidates.length,
          mainHost: _host,
          noiseCount: _prefilter.noiseCount,
        ),
    ];
    var preview = [
      '指令：$instruction',
      '自动带入最近 ${_prefilter.takenCount} 条抓包，本地去噪声 ${_prefilter.noiseCount} 条，'
          '聚合 ${candidates.length} 类候选，分 ${ranges.length} 批发送。只送脱敏结构，凭证原值绝不发送。',
      if (_prefilter.hint.isNotEmpty) _prefilter.hint,
      '以下为逐批实发内容：',
      for (var b = 0; b < payloads.length; b++) '\n===== 第 ${b + 1}/${ranges.length} 批 =====\n${payloads[b]}',
    ].join('\n');
    if (!await _previewConfirm('发送前预览（已脱敏，预览=实发）', preview, '确认发送分析')) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _busyText = 'AI 分析中：第 1/${ranges.length} 批…';
      _answer = '';
    });
    try {
      for (var b = 0; b < ranges.length; b++) {
        if (mounted) setState(() => _busyText = 'AI 分析中：第 ${b + 1}/${ranges.length} 批…');
        if (ranges.length > 1 && mounted) {
          setState(() => _answer += '${_answer.isEmpty ? "" : "\n\n"}—— 第 ${b + 1}/${ranges.length} 批 ——\n');
        }
        await AiClient.chatStream(profile, [
          {'role': 'system', 'content': _systemPrompt},
          {'role': 'user', 'content': payloads[b]},
        ], onDelta: (d) {
          if (mounted) setState(() => _answer += d);
        });
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('分析失败：$e'), duration: const Duration(seconds: 8)));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _runAdAnalysis() async {
    var stats = aggregateOneTapDomains(_samples);
    if (stats.isEmpty) return;
    var profile = await _profileOrHint();
    if (profile == null || !mounted) return;
    var ranges = batchRanges(stats.length, batchSize: 50);
    var payloads = <String>[
      for (var (start, end) in ranges) buildDomainClassifyPayload(stats.sublist(start, end)),
    ];
    var taken = _samples.length > autoCheckinLimit ? autoCheckinLimit : _samples.length;
    var preview = [
      '取最近 $taken 条抓包做域名聚合，共 ${stats.length} 个域名，分 ${ranges.length} 批发送。'
          '只送域名与次数/流量/状态分布，不送 token、完整 URL 参数、Cookie。',
      if (_samples.length > autoCheckinLimit)
        '当前共 ${_samples.length} 条，超过上限 $autoCheckinLimit 条，只取最近 $autoCheckinLimit 条，其余未带入；可清掉旧包后分批再分析。',
      '以下为逐批实发内容：',
      for (var b = 0; b < payloads.length; b++) '\n===== 第 ${b + 1}/${ranges.length} 批 =====\n${payloads[b]}',
    ].join('\n');
    if (!await _previewConfirm('发送前预览（只送域名和计数，预览=实发）', preview, '确认发送分析')) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _busyText = 'AI 分析广告域名中…';
      _adStats = stats;
    });
    var items = <({String host, String category, String reason})>[];
    var dropped = 0;
    try {
      for (var b = 0; b < ranges.length; b++) {
        var buf = StringBuffer();
        await AiClient.chatStream(profile, [
          {'role': 'system', 'content': '你是域名分类助手，只按要求输出 JSON，不解释。'},
          {'role': 'user', 'content': payloads[b]},
        ], onDelta: buf.write);
        var parsed = parseDomainClassify(buf.toString());
        items.addAll(parsed.items.where((e) => stats.any((s) => s.host == e.host)));
        dropped += parsed.dropped;
      }
    } catch (e) {
      if (mounted) {
        setState(() => _busy = false);
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('广告分析失败：$e'), duration: const Duration(seconds: 8)));
      }
      return;
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      _adItems = items;
      _adDropped = dropped;
      // 默认勾选广告/统计，但不自动屏蔽，须用户确认才写入
      _adSelected = items.where((e) => e.category != '正常').map((e) => e.host).toSet();
    });
    if (items.isEmpty) {
      ScaffoldMessenger.of(context)
          .showSnackBar(const SnackBar(content: Text('AI 回复里没解析到域名分类，未写入任何规则')));
    }
  }

  Future<void> _confirmBlockAds() async {
    var hosts = _adSelected.toList()..sort();
    if (hosts.isEmpty) return;
    var ok = await _previewConfirm('屏蔽规则预览（确认才写入）', adBlockPreviewText(hosts), '确认屏蔽 ${hosts.length} 个');
    if (!ok || !mounted) return; // 取消不写入
    var done = 0;
    var failed = <String>[];
    for (var host in hosts) {
      try {
        await applyRule(blockRuleForDomain(host));
        done++;
      } catch (e) {
        failed.add('$host: $e');
      }
    }
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
        content: Text('屏蔽完成：成功 $done 个${failed.isEmpty ? "" : "，失败 ${failed.length} 个：${failed.join("；")}"}，可在域名统计页撤销'),
        duration: const Duration(seconds: 8)));
    setState(() => _adSelected = {});
  }

  @override
  Widget build(BuildContext context) {
    var candidates = _prefilter.candidates;
    var summary = autoCheckinSummaryText(
      prefilter: _prefilter,
      judgements: _judgements,
      aiSummary: _aiSummary,
      aiFlow: _aiFlow,
    );
    return Scaffold(
      appBar: AppBar(title: const Text('AI 一键分析')),
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(
            '打什么分析什么：自动带入当前抓包（最近 $autoCheckinLimit 条，本地去噪声聚合、脱敏分批），'
            '不用导出、不用自己挑包。凭证原值不送 AI。',
            style: const TextStyle(fontSize: 13),
          ),
          const SizedBox(height: 8),
          Row(children: [
            Expanded(
              child: TextField(
                controller: _instructionController,
                minLines: 1,
                maxLines: 3,
                decoration: const InputDecoration(
                  hintText: '输入你想分析的问题',
                  isDense: true,
                  border: OutlineInputBorder(),
                ),
                onSubmitted: (_) => _submitInstruction(),
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.icon(
              icon: const Icon(Icons.auto_awesome_outlined, size: 16),
              label: const Text('分析'),
              onPressed: _busy ? null : _submitInstruction,
            ),
          ]),
          if (_intent == OneTapIntent.checkinScript) ...[
          const SizedBox(height: 8),
          Row(children: [
            Expanded(
              child: TextField(
                controller: _domainController,
                decoration: const InputDecoration(
                  labelText: '域名筛选（可选，如 amcfortune）',
                  isDense: true,
                  border: OutlineInputBorder(),
                ),
                onSubmitted: (_) => setState(_runPrefilter),
              ),
            ),
            const SizedBox(width: 8),
            OutlinedButton(
              onPressed: _busy ? null : () => setState(_runPrefilter),
              child: const Text('重新预筛'),
            ),
          ]),
          ],
          const SizedBox(height: 8),
          Text(
              _intent == OneTapIntent.adDomains
                  ? '域名聚合：${_adStats.length} 个域名${_adItems.isEmpty ? "" : "，AI 已分类 ${_adItems.length} 个${_adDropped > 0 ? "，丢弃 $_adDropped 条" : ""}，勾选后确认才屏蔽，不自动屏蔽"}'
                  : _analyzed
                      ? summary
                      : '预筛结果：\n$summary',
              style: const TextStyle(fontSize: 13)),
          if (_busy) ...[
            const SizedBox(height: 8),
            Row(children: [
              const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2)),
              const SizedBox(width: 10),
              Text(_busyText, style: const TextStyle(fontSize: 13)),
            ]),
          ],
          const SizedBox(height: 8),
          Expanded(
            flex: 3,
            child: _intent == OneTapIntent.adDomains
                ? (_adItems.isEmpty
                    ? const Center(child: Text('还没有分类结果，输入指令后点「分析」'))
                    : ListView.builder(
                        itemCount: _adItems.length,
                        itemBuilder: (_, i) {
                          var e = _adItems[i];
                          var stat = _adStats.where((s) => s.host == e.host).firstOrNull;
                          return CheckboxListTile(
                            dense: true,
                            value: _adSelected.contains(e.host),
                            title: Text('${e.host} → ${e.category}',
                                style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                            subtitle: Text(
                              '${stat == null ? "" : "${stat.count} 次 · ${_fmtBytes(stat.bytes)} · ${stat.statusText}"}'
                              '${e.reason.isEmpty ? "" : "\n${e.reason}"}',
                              style: const TextStyle(fontSize: 11),
                            ),
                            onChanged: _busy
                                ? null
                                : (v) => setState(() {
                                      if (v == true) {
                                        _adSelected.add(e.host);
                                      } else {
                                        _adSelected.remove(e.host);
                                      }
                                    }),
                          );
                        },
                      ))
                : candidates.isEmpty
                ? const Center(child: Text('预筛后没有候选包，换个域名筛选或先抓包（记得点一次签到）'))
                : ListView.builder(
                    itemCount: candidates.length,
                    itemBuilder: (_, i) {
                      var c = candidates[i];
                      var cat = effectiveAutoCategory(c, i, _judgements);
                      var judgement = _judgements[i];
                      return CheckboxListTile(
                        dense: true,
                        value: _selected.contains(i),
                        title: Text(
                          '#${i + 1} [${autoCheckinCategoryLabel(cat)}] ${c.sample.method} ${c.host}${c.sample.path}（×${c.count}）',
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 12),
                        ),
                        subtitle: Text(
                          judgement != null && judgement.reason.isNotEmpty
                              ? judgement.reason
                              : '本地初判：${checkinKindLabel(c.localKind)}',
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 11),
                        ),
                        onChanged: _busy
                            ? null
                            : (v) => setState(() {
                                  if (v == true) {
                                    _selected.add(i);
                                  } else {
                                    _selected.remove(i);
                                  }
                                  _script = '';
                                  _problems = [];
                                }),
                      );
                    },
                  ),
          ),
          Wrap(spacing: 8, runSpacing: 8, children: [
            if (_intent == OneTapIntent.adDomains)
              FilledButton.icon(
                icon: const Icon(Icons.block_outlined, size: 16),
                label: Text('生成屏蔽规则（已选 ${_adSelected.length}）'),
                onPressed: _busy || _adSelected.isEmpty ? null : _confirmBlockAds,
              ),
            if (_intent == OneTapIntent.checkinScript) ...[
            FilledButton.icon(
              icon: const Icon(Icons.auto_awesome_outlined, size: 16),
              label: Text(_analyzed ? '重新分析分类' : '分析分类'),
              onPressed: _busy || candidates.isEmpty ? null : _analyze,
            ),
            FilledButton.icon(
              icon: const Icon(Icons.description_outlined, size: 16),
              label: const Text('按总结生成脚本'),
              onPressed: _busy || !_analyzed || _selected.isEmpty ? null : _generate,
            ),
            OutlinedButton.icon(
              icon: const Icon(Icons.copy, size: 16),
              label: const Text('复制脚本'),
              onPressed: _script.isEmpty || _busy
                  ? null
                  : () async {
                      if (_problems.isNotEmpty) {
                        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                            content: Text('脚本校验未通过，已拒绝复制：${_problems.join("；")}'),
                            duration: const Duration(seconds: 8)));
                        return;
                      }
                      await Clipboard.setData(ClipboardData(text: _script));
                      if (mounted) {
                        ScaffoldMessenger.of(context)
                            .showSnackBar(const SnackBar(content: Text('已复制，粘贴到青龙脚本后填环境变量')));
                      }
                    },
            ),
            OutlinedButton.icon(
              icon: const Icon(Icons.share_outlined, size: 16),
              label: const Text('导出 .py / 分享'),
              onPressed: _script.isEmpty || _busy ? null : _exportPy,
            ),
            ],
          ]),
          if (_intent == OneTapIntent.checkinScript && _analyzed && !_hasAction) ...[
            const SizedBox(height: 8),
            const Text('⚠ 缺签到动作包，不能生成签到脚本。请回到小程序点一次「签到」补抓动作包，再回来重新分析。',
                style: TextStyle(fontSize: 13, color: Colors.red)),
          ],
          if (_problems.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text('⚠ 校验未通过（拒绝导出）：\n${_problems.join("\n")}',
                style: const TextStyle(fontSize: 13, color: Colors.red)),
          ],
          const SizedBox(height: 8),
          Expanded(
            flex: 2,
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                border: Border.all(color: Theme.of(context).dividerColor),
                borderRadius: BorderRadius.circular(8),
              ),
              child: SingleChildScrollView(
                child: SelectableText(
                  _intent == OneTapIntent.general
                      ? (_answer.isEmpty ? 'AI 回答会显示在这里。' : _answer)
                      : _intent == OneTapIntent.adDomains
                          ? '勾选要屏蔽的域名，点「生成屏蔽规则」预览确认后才写入；取消不写入。'
                          : _script.isEmpty
                              ? '还没有生成。看总结和勾选步骤没问题，再点「按总结生成脚本」。'
                              : _script,
                  style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                ),
              ),
            ),
          ),
        ]),
      ),
    );
  }
}

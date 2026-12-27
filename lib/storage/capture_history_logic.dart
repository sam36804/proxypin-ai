// 抓包历史持久化纯逻辑（无 Flutter 依赖，可独立探针测试）。
// 格式：JSONL，每行一条 HAR entry；同一 _id 后写覆盖先写（响应到达后补写）。
import 'dart:convert';

const int captureHistoryMaxEntries = 2000;
const int captureHistoryMaxBytes = 50 * 1024 * 1024;
const int captureHistoryMaxBodyChars = 256 * 1024;
const String captureHistoryTruncatedMark = '\n[ProxyPin 历史记录：body 过大已截断保存]';

/// 截断 HAR entry 中过大的请求/响应 body 并标注，返回是否截断。原地修改 [har] 副本。
bool truncateHarBodies(Map har, {int maxBodyChars = captureHistoryMaxBodyChars}) {
  var truncated = false;
  void trunc(Map? holder, String key, List? headers) {
    if (holder == null) return;
    var text = holder[key];
    if (text is String && text.length > maxBodyChars) {
      holder[key] = text.substring(0, maxBodyChars) + captureHistoryTruncatedMark;
      truncated = true;
      headers?.add({'name': 'x-proxypin-history', 'value': 'body truncated for history storage'});
    }
  }

  var request = har['request'] as Map?;
  trunc(request?['postData'] as Map?, 'text', request?['headers'] as List?);
  var response = har['response'] as Map?;
  trunc(response?['content'] as Map?, 'text', response?['headers'] as List?);
  if (truncated) har['_historyTruncated'] = true;
  return truncated;
}

String encodeHistoryLine(Map har) => jsonEncode(har);

class HistoryParseResult {
  final List<Map> entries;
  final int skipped;
  HistoryParseResult(this.entries, this.skipped);
}

/// 容错解析 JSONL：坏行/缺字段跳过计数，不拖垮全部；
/// 同 _id 保留最后一次出现；最后按条数与总字节双上限淘汰最旧。
HistoryParseResult parseHistoryLines(Iterable<String> lines,
    {int maxEntries = captureHistoryMaxEntries, int maxBytes = captureHistoryMaxBytes}) {
  var skipped = 0;
  var byId = <String, Map>{};
  var order = <String>[];
  var anon = 0;
  for (var line in lines) {
    var s = line.trim();
    if (s.isEmpty) continue;
    if (s.endsWith(',')) s = s.substring(0, s.length - 1);
    try {
      var decoded = jsonDecode(s);
      if (decoded is! Map) {
        skipped++;
        continue;
      }
      var request = decoded['request'];
      if (request is! Map || request['url'] == null || request['method'] == null) {
        skipped++;
        continue;
      }
      var id = decoded['_id']?.toString() ?? 'anon-${anon++}';
      if (byId.containsKey(id)) order.remove(id);
      byId[id] = decoded;
      order.add(id);
    } catch (_) {
      skipped++;
    }
  }
  var entries = order.map((id) => byId[id]!).toList();
  entries = capHistoryEntries(entries, maxEntries: maxEntries, maxBytes: maxBytes);
  return HistoryParseResult(entries, skipped);
}

/// 按条数/总字节双上限保留最新（列表尾部为最新）。
List<Map> capHistoryEntries(List<Map> entries,
    {int maxEntries = captureHistoryMaxEntries, int maxBytes = captureHistoryMaxBytes}) {
  var result = entries.length > maxEntries ? entries.sublist(entries.length - maxEntries) : List<Map>.of(entries);
  var total = 0;
  var keepFrom = result.length;
  for (var i = result.length - 1; i >= 0; i--) {
    var size = utf8.encode(jsonEncode(result[i])).length + 1;
    if (total + size > maxBytes && keepFrom < result.length) break;
    total += size;
    keepFrom = i;
    if (total > maxBytes) break;
  }
  return result.sublist(keepFrom);
}

int historyEntriesBytes(List<Map> entries) =>
    entries.fold(0, (sum, e) => sum + utf8.encode(jsonEncode(e)).length + 1);

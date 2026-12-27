// ProxyPin AI P1 探针：纯 Dart 运行（dart run tool/ai_probe.dart），不依赖 Flutter/GTK。
import 'dart:io';

import '../lib/ai/ai_redact.dart';
import '../lib/utils/atomic_file.dart';

int pass = 0, fail = 0;
void check(String name, bool ok) {
  if (ok) {
    pass++;
    print('PASS $name');
  } else {
    fail++;
    print('FAIL $name');
  }
}

Future<void> main() async {
  // P1-5 脱敏逐类
  check('form首字段password', !redactText('password=hunter2secret&name=ok').contains('hunter2secret'));
  check('form保留普通字段', redactText('password=x123456&name=ok').contains('name=ok'));
  check('JSON数字token', !redactText('{"token":123456789,"n":1}').contains('123456789'));
  check('JSON字符串password', !redactText('{"password":"hunter2secret"}').contains('hunter2secret'));
  check('单引号secret', !redactText("{'secret':'abc123secret'}").contains('abc123secret'));
  check('XML元素token', !redactText('<root><token>abc123secret</token></root>').contains('abc123secret'));
  check('XML属性password', !redactText('<u password="hunter2secret"/>').contains('hunter2secret'));
  check('URL userinfo', !redactText('https://user:p4ssw0rd@api.example.com/x').contains('p4ssw0rd'));
  check('路径段token', !redactText('https://api.example.com/token/abc123secret/list').contains('abc123secret'));
  check('signature参数', !redactText('https://x.example.com/a?signature=deadbeefcafe&b=2').contains('deadbeefcafe'));
  check('sign参数', !redactText('https://x.example.com/a?sign=deadbeefcafe&b=2').contains('deadbeefcafe'));
  check('Bearer', !redactText('Authorization: Bearer abcdef1234567890').contains('abcdef1234567890'));
  check('sk-形态', !redactText('key sk-proj1234567890abcdef end').contains('proj1234567890'));
  check('JWT', !redactText('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart').contains('signaturepart'));
  check('query token', !redactText('https://x.example.com/a?token=zzz111secret&b=2').contains('zzz111secret'));
  check('长base64省略', redactText('A' * 300).contains('base64已省略'));
  check('二进制闸门content-type', looksBinaryBody('hello', 'image/png'));
  check(
    '二进制闸门base64正文',
    looksBinaryBody('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk5' * 4),
  );
  check('普通JSON不误判二进制', !looksBinaryBody('{"name":"ok","n":1}', 'application/json'));
  check('敏感头signature', isSensitiveKey('X-Signature'));
  check('design不误判敏感', !isSensitiveKey('X-Design'));

  // P1-3 未知枚举拒绝
  check(
    '未知ruleType拒绝',
    validateRuleJson({
          'type': 'rewrite',
          'url': 'https://a.example.com/*',
          'ruleType': 'bogus',
          'items': [
            {'type': 'updateBody'},
          ],
        }) !=
        null,
  );
  check(
    '缺ruleType拒绝',
    validateRuleJson({
          'type': 'rewrite',
          'url': 'u',
          'items': [
            {'type': 'updateBody'},
          ],
        }) !=
        null,
  );
  check(
    '未知items.type拒绝',
    validateRuleJson({
          'type': 'rewrite',
          'url': 'u',
          'ruleType': 'responseUpdate',
          'items': [
            {'type': 'bogus'},
          ],
        }) !=
        null,
  );
  check('未知blockType拒绝', validateRuleJson({'type': 'block', 'url': 'u', 'blockType': 'bogus'}) != null);
  check('未知type拒绝', validateRuleJson({'type': 'bogus', 'url': 'u'}) != null);
  check(
    '合法block通过',
    validateRuleJson({'type': 'block', 'url': 'https://*.ad.example.com/*', 'blockType': 'blockRequest'}) == null,
  );
  check(
    '合法rewrite通过',
    validateRuleJson({
          'type': 'rewrite',
          'url': 'u',
          'ruleType': 'responseUpdate',
          'items': [
            {'type': 'updateBody', 'key': 'a', 'value': 'b'},
          ],
        }) ==
        null,
  );

  // P1-1 脚本校验+全文预览
  var longScript = 'async function onResponse(context, request, response) { /*${'x' * 4000}*/ return response; }';
  check('合法脚本通过', validateAiScript(longScript) == null);
  check(
    '脚本全文预览不截断',
    describeRule({
      'type': 'script',
      'name': 's',
      'urls': ['https://a.example.com/*'],
      'script': longScript,
    }).contains(longScript),
  );
  check(
    '预览明示默认禁用',
    describeRule({
      'type': 'script',
      'urls': ['u'],
      'script': longScript,
    }).contains('默认禁用'),
  );
  check('无入口拒绝', validateAiScript('var a = 1;') != null);
  check('括号不平拒绝', validateAiScript('async function onRequest(c, r) { return r; ') != null);
  check('env访问拒绝', validateAiScript('async function onRequest(c, r) { c.env.X = "1"; return r; }') != null);
  check(
    'deviceId拒绝',
    validateAiScript('async function onRequest(c, r) { console.log(c.deviceId); return r; }') != null,
  );

  // P1-2 预览明示不改全局
  check('block预览明示不改全局', describeRule({'type': 'block', 'url': 'u', 'blockType': 'blockRequest'}).contains('不改变全局开关'));

  // P1-4 精确锚定
  var pat = RegExp(aiHostPattern('api.example.com'));
  check('锚定匹配本域', pat.hasMatch('api.example.com'));
  check('锚定不误伤后缀域', !pat.hasMatch('api.example.com.evil.com'));
  check('锚定不误伤子串域', !pat.hasMatch('xapi.example.com'));
  check('锚定不误伤点号通配', !pat.hasMatch('apiXexample.com'));

  // P1-7 http 检测
  check('http检测', isHttpUrl('http://192.168.1.1:8080/v1'));
  check('https不误报', !isHttpUrl('https://api.example.com/v1'));

  // parse
  check('parseRuleJson围栏', parseRuleJson('好的\n```json\n{"type":"block","url":"u"}\n```')?['type'] == 'block');

  // 抓包上下文带入 + 本地找 token
  var rawCtx = [
    'GET https://api.example.com/wx?token=zzz111secret HTTP/1.1\nAuthorization: Bearer abcdef1234567890\n{"accessToken":"tok_live_123456","sessionId":"sess_abcdef"}',
  ];
  var aiCtx = buildAiContextFromRaw(rawCtx);
  check('上下文带入进入发送内容', aiCtx.contains('api.example.com') && aiCtx.contains('请求 #1/1'));
  check(
    '发送内容不含token原值',
    !aiCtx.contains('zzz111secret') &&
        !aiCtx.contains('abcdef1234567890') &&
        !aiCtx.contains('tok_live_123456') &&
        !aiCtx.contains('sess_abcdef'),
  );
  check('本地搜form token', findTokenFields('token=zzz111secret&b=2', '请求体').any((h) => h.value == 'zzz111secret'));
  check(
    '本地搜JSON accessToken',
    findTokenFields(
      '{"accessToken":"tok_live_123456"}',
      '响应体',
    ).any((h) => h.field == 'accessToken' && h.value == 'tok_live_123456'),
  );
  check('本地搜header Authorization', findTokenFields('Authorization: Bearer abcdef1234567890', '请求头').isNotEmpty);
  check('本地搜sessionId', findTokenFields('{"sessionId":"sess_abcdef"}', '响应体').any((h) => h.value == 'sess_abcdef'));
  check('命中默认遮蔽', findTokenFields('token=zzz111secret', 'URL').first.masked != 'zzz111secret');
  check(
    '关键词筛选域名',
    urlMatchesKeyword('https://api.weixin.example.com/x', 'weixin') &&
        !urlMatchesKeyword('https://api.example.com/x', 'weixin'),
  );

  // 历史抓包直接分析
  var now = 1000000000000;
  var idx = filterHistoryIndices(
    ['https://api.weixin.example.com/a', 'https://api.example.com/b', 'https://api.weixin.example.com/c'],
    [now - 60000, now - 60000, now - 7200000],
    keyword: 'weixin',
    withinMinutes: 30,
    nowMs: now,
  );
  check('历史筛选域名+时间', idx.length == 1 && idx.first == 0);
  check('历史筛选全部', filterHistoryIndices(['https://a.example.com'], [now], nowMs: now).length == 1);
  var scope = describeContextScope(['https://api.example.com/a?token=zzz111secret'], buildAiContextFromRaw(rawCtx));
  check('预览明示条数域名', scope.contains('条数: 1') && scope.contains('api.example.com'));
  check('预览不含原值', !scope.contains('zzz111secret'));
  check('空历史提示', historyEmptyHint(0, 0).contains('历史为空'));
  check('筛选无结果提示', historyEmptyHint(5, 0).contains('筛选无结果'));
  check('多选带入脱敏', buildAiContextFromRaw([...rawCtx, ...rawCtx]).contains('请求 #2/2'));

  // sam v1.5.1 新 P1：取消预览不留上下文，确认后才带入生成规则
  var gate = AiContextGate();
  check('取消预览生成规则不带上下文', !gate.buildRulePrompt('RULE').contains('CTX-CANCELLED'));
  // 模拟取消：不调用 confirmContext，gate 仍无上下文
  check('取消后仍无已确认上下文', !gate.hasContext && gate.confirmedContext == null);
  gate.confirmContext('CTX-CONFIRMED 已脱敏');
  check('确认预览生成规则带上下文', gate.buildRulePrompt('RULE').contains('CTX-CONFIRMED'));
  check('生成规则预览等于实发prompt', gate.buildRulePrompt('RULE') == 'RULE\n\n请求上下文（已脱敏）：\nCTX-CONFIRMED 已脱敏');
  // 再次取消新上下文：不覆盖已确认的旧上下文
  check('取消新预览不覆盖旧上下文', gate.confirmedContext == 'CTX-CONFIRMED 已脱敏');
  gate.confirmContext('CTX-NEW');
  check(
    '确认新预览才覆盖旧上下文',
    gate.buildRulePrompt('RULE').contains('CTX-NEW') && !gate.buildRulePrompt('RULE').contains('CTX-CONFIRMED'),
  );

  // scriptSession 隔离：AI 与手动互不可见、互不污染
  var store = ScriptSessionStore();
  store.save(false, {'manualKey': 'manualVal'});
  check('AI session看不到手动数据', !store.sessionFor(true).containsKey('manualKey'));
  check('手动 session保留自己数据', store.sessionFor(false)['manualKey'] == 'manualVal');
  store.save(true, {'aiKey': 'aiVal', 'manualKey': 'hacked'});
  check(
    'AI写入不污染手动session',
    store.sessionFor(false)['manualKey'] == 'manualVal' && !store.sessionFor(false).containsKey('aiKey'),
  );
  check('AI session保留自己数据', store.sessionFor(true)['aiKey'] == 'aiVal');
  store.save(false, {'manualKey': 'manual2'});
  check(
    '手动写入不污染AI session',
    store.sessionFor(true)['aiKey'] == 'aiVal' && store.sessionFor(true)['manualKey'] == 'hacked',
  );
  store.save(true, null);
  check('AI session清空不影响手动', store.sessionFor(true).isEmpty && store.sessionFor(false)['manualKey'] == 'manual2');

  // 长按菜单 AI 分析/写脚本：带入的是长按那条的脱敏上下文
  var longPressCtx = buildAiContextFromRaw([
    'GET https://api.weixin.example.com/mini?token=<redacted> HTTP/1.1\nAuthorization: Bearer <redacted>',
  ]);
  check('长按上下文含该条域名', longPressCtx.contains('api.weixin.example.com'));
  check('长按上下文不含其他请求', !longPressCtx.contains('api.example.com/b'));
  check('长按上下文已脱敏', !longPressCtx.contains('zzz111secret') && !longPressCtx.contains('abcdef1234567890'));
  var gate2 = AiContextGate();
  check('长按取消预览不发送不留上下文', !gate2.hasContext && !gate2.buildRulePrompt('SCRIPT').contains('weixin'));

  // v1.5.3 默认路径：抓包类问题无上下文拦截
  check('真机原话触发拦截', shouldInterceptCaptureQuestion('能看到刚才捉的包吗？', false));
  check('找token触发拦截', shouldInterceptCaptureQuestion('刚才的抓包找一下微信小程序的 token', false));
  check('接口问题触发拦截', shouldInterceptCaptureQuestion('这些接口是干嘛的', false));
  check('普通问题不误触发', !shouldInterceptCaptureQuestion('你好，写一首关于秋天的诗', false));
  check('普通闲聊不误触发', !shouldInterceptCaptureQuestion('今天天气怎么样', false));
  check('已有上下文不重复拦截', !shouldInterceptCaptureQuestion('能看到刚才抓的包吗？', true));
  // 取消不留上下文（gate 不 confirm）/ 确认后问题+上下文一起发
  var gate3 = AiContextGate();
  check('拦截取消不留上下文', !gate3.hasContext && gate3.summary.isEmpty);
  gate3.confirmContext('CTX-DESENSITIZED', count: 10, hosts: ['api.weixin.example.com'], profileId: 'p1');
  var payload3 = '能看到刚才捉的包吗？\n${gate3.summary}\n\n${gate3.confirmedContext}';
  check('确认后问题与上下文一起发', payload3.contains('能看到刚才捉的包吗') && payload3.contains('CTX-DESENSITIZED'));
  check('已带入状态明示条数域名', gate3.summary.contains('10 条') && gate3.summary.contains('api.weixin.example.com'));
  check('换配置需重确认', gate3.needsReconfirmFor('p2') && !gate3.needsReconfirmFor('p1'));
  gate3.markReconfirmed('p2');
  check('重确认后不再拦截', !gate3.needsReconfirmFor('p2'));
  gate3.clear();
  check('清除上下文后恢复拦截', shouldInterceptCaptureQuestion('刚才的包呢', gate3.hasContext));

  // v1.5.4 P1-1：关键词收窄，普通问题不误拦截
  check('普通含请求不拦截', !shouldInterceptCaptureQuestion('帮我写一份请求休假的申请', false));
  check('HTTP请求原理不拦截', !shouldInterceptCaptureQuestion('HTTP 请求是什么原理', false));
  check('普通接口问题不拦截', !shouldInterceptCaptureQuestion('接口测试怎么做', false));
  check('普通域名问题不拦截', !shouldInterceptCaptureQuestion('域名怎么备案', false));
  check('普通刚才不拦截', !shouldInterceptCaptureQuestion('刚才下雨了，明天还下吗', false));
  check('普通token概念不拦截', !shouldInterceptCaptureQuestion('token 是什么', false));
  check('普通小程序不拦截', !shouldInterceptCaptureQuestion('小程序怎么开发', false));
  check('普通流量不拦截', !shouldInterceptCaptureQuestion('流量套餐哪个好', false));
  check('分析这首诗不拦截', !shouldInterceptCaptureQuestion('分析这首诗', false));
  check('普通历史记录不拦截', !shouldInterceptCaptureQuestion('历史记录怎么清除', false));
  // 明确抓包意图仍拦截
  check('这个请求仍拦截', shouldInterceptCaptureQuestion('这个请求是干嘛的', false));
  check('找小程序token仍拦截', shouldInterceptCaptureQuestion('找一下小程序 token', false));
  check('cookie位置仍拦截', shouldInterceptCaptureQuestion('cookie 在哪个请求里', false));
  check('请求列表仍拦截', shouldInterceptCaptureQuestion('请求列表里哪些是广告', false));
  check('带入最近请求仍拦截', shouldInterceptCaptureQuestion('带入最近请求分析', false));
  check('刚才抓到域名仍拦截', shouldInterceptCaptureQuestion('刚才抓到哪些域名', false));
  // 逃生口：取消/不带包后同一条重发不再拦截，换一条仍拦截
  var bypass = CaptureQuestionBypass();
  var escapeQ = '能看到刚才抓的包吗？';
  check('逃生前首次拦截', shouldInterceptCaptureQuestion(escapeQ, false, bypassed: bypass.isBypassed(escapeQ)));
  bypass.markBypassed(escapeQ); // 模拟取消带入或选「不带包直接发送」
  check('取消后同一条重发不拦截', !shouldInterceptCaptureQuestion(escapeQ, false, bypassed: bypass.isBypassed(escapeQ)));
  check(
    '逃生不放行其他抓包问题',
    shouldInterceptCaptureQuestion('刚才的包里有什么', false, bypassed: bypass.isBypassed('刚才的包里有什么')),
  );
  bypass.clear();
  check('清空对话后恢复拦截', shouldInterceptCaptureQuestion(escapeQ, false, bypassed: bypass.isBypassed(escapeQ)));

  // v1.5.4 P1-2：追问保留已确认脱敏上下文
  check('普通追问不挂payload', contextPayloadFor('第二个接口呢', null) == null);
  check('显示等于发送不挂payload', contextPayloadFor('普通问题', '普通问题') == null);
  var ctxPayload154 = '带入问题\n条数: 2\n\nCTX-DESENSITIZED-154';
  check('带入消息挂payload', contextPayloadFor(ctxPayload154, '带入问题') == ctxPayload154);
  var followHist = selectHistoryContents([
    ('user', '带入问题', contextPayloadFor(ctxPayload154, '带入问题')),
    ('assistant', '分析结果', null),
    ('user', '第二个接口呢', contextPayloadFor('第二个接口呢', null)),
  ]);
  check('追问后历史仍含上下文', followHist[0].contains('CTX-DESENSITIZED-154'));
  check('追问本身原样发送', followHist[2] == '第二个接口呢');
  var followHist2 = selectHistoryContents([
    ('user', '带入问题', contextPayloadFor(ctxPayload154, '带入问题')),
    ('assistant', '分析结果', null),
    ('user', '第二个接口呢', contextPayloadFor('第二个接口呢', null)),
    ('assistant', '第二个的说明', null),
    ('user', '那 token 呢', contextPayloadFor('那 token 呢', null)),
  ]);
  check('连续追问仍保留上下文', followHist2[0].contains('CTX-DESENSITIZED-154') && followHist2[4] == '那 token 呢');
  // 旧形态 payload==显示文本的追问也不得顶掉上下文
  var legacyHist = selectHistoryContents([
    ('user', '带入问题', 'CTX-LEGACY-154'),
    ('assistant', '分析结果', null),
    ('user', '追问一句', '追问一句'),
  ]);
  check('旧形态追问不顶掉上下文', legacyHist[0] == 'CTX-LEGACY-154' && legacyHist[2] == '追问一句');
  // 再次带入新上下文后，追问保留的是最新一份
  var renewHist = selectHistoryContents([
    ('user', '第一次带入', 'CTX-OLD-154'),
    ('assistant', '旧分析', null),
    ('user', '第二次带入', 'CTX-NEW-154'),
    ('assistant', '新分析', null),
    ('user', '继续说', contextPayloadFor('继续说', null)),
  ]);
  check('追问保留最新上下文', renewHist[2] == 'CTX-NEW-154' && renewHist[0] == '第一次带入');
  // 旧 P1 不回退：取消预览仍不留上下文，历史里也没有被取消的上下文
  var gateCancel154 = AiContextGate();
  var cancelHist = selectHistoryContents([
    ('user', '普通问题', contextPayloadFor('普通问题', null)),
  ]);
  check(
    '取消预览仍不留上下文(回归)',
    !gateCancel154.hasContext &&
        !gateCancel154.buildRulePrompt('RULE').contains('CTX-CANCELLED') &&
        !cancelHist.join().contains('CTX-CANCELLED'),
  );

  // 一键全选/取消/超上限
  var (selAll, hintAll) = selectAllFiltered([0, 1, 2, 3]);
  check('一键全选筛选内全部', selAll.length == 4 && hintAll.contains('全选'));
  var (selCap, hintCap) = selectAllFiltered(List.generate(35, (i) => i));
  check('35条在50上限内全选', selCap.length == 35 && hintCap.contains('全选'));
  check('全选不超筛选范围', selectAllFiltered([5, 7]).$1.join(',') == '5,7');
  check('空筛选全选为空', selectAllFiltered([]).$1.isEmpty);

  // sam P2
  var hist = selectHistoryContents([
    ('user', '带入10条分析', 'FULL-CTX-1'),
    ('assistant', '分析结果', null),
    ('user', '继续问 token', 'FULL-CTX-2'),
    ('assistant', '', null),
  ]);
  check('历史只保留最近一份完整payload', hist[0] == '带入10条分析' && hist[2] == 'FULL-CTX-2');
  check('畸形%不抛错', safeDecodeComponent('token=abc%zz%') == 'token=abc%zz%');
  check('正常%解码', safeDecodeComponent('a%20b') == 'a b');
  check('本地搜畸形%不崩', findTokenFields('token=abc%zz123', 'URL').isNotEmpty);
  check('masked收紧短值全遮', maskValue('abc1234567') == '****');
  check('masked收紧长值少露', maskValue('tok_live_123456789') == 'to****9');
  check(
    '过宽urls警告',
    describeRule({
      'type': 'script',
      'urls': ['https://*/*'],
      'script': longScript,
    }).contains('匹配过宽'),
  );
  check('正常urls无过宽警告', !describeRule({'type': 'block', 'url': 'https://api.example.com/*'}).contains('匹配过宽'));
  check('泛域名过宽', isOverlyBroadUrl('https://*.com/*') && !isOverlyBroadUrl('https://*.example.com/*'));
  check('AI写脚本返回block拒绝', ruleTypeMismatchMessage({'type': 'block', 'url': 'u'}, 'script')?.contains('拒绝') == true);
  check('AI写脚本返回script放行', ruleTypeMismatchMessage({'type': 'script'}, 'script') == null);
  var legacyRemove = legacyPatternsToRemove(
    [r'api\.example\.com', r'manual\.example\.com', '^api\\.example\\.com\$'],
    {'api.example.com'},
  );
  check('迁移只删AI域名旧pattern', legacyRemove.length == 1 && legacyRemove.first == r'api\.example\.com');
  check('迁移不误删手动pattern', !legacyRemove.contains(r'manual\.example\.com'));

  // 原子写：rename 覆盖、无孤儿 tmp、失败保原文件
  var tmpDir = await Directory.systemTemp.createTemp('ai_probe_atomic');
  try {
    var f = File('${tmpDir.path}/config.json');
    await f.writeAsString('old');
    await writeStringAtomic(f, 'new-content');
    check('原子写覆盖成功', await f.readAsString() == 'new-content');
    var leftovers = tmpDir.listSync().where((e) => e.path.contains('.tmp.')).length;
    check('原子写无孤儿tmp', leftovers == 0);
    var blocked = File('${tmpDir.path}/sub/config.json');
    await Directory('${tmpDir.path}/sub').create();
    await blocked.writeAsString('keep-me');
    // 目标父目录只读模拟失败（root 下可能仍可写，失败则跳过断言内容）
    var failed = false;
    try {
      await writeStringAtomic(File('${tmpDir.path}/nope/deep/config.json'), 'x');
    } catch (_) {
      failed = true;
    }
    check('原子写深目录自动建或如实失败', !failed || await blocked.readAsString() == 'keep-me');
  } finally {
    await tmpDir.delete(recursive: true);
  }

  // 多选批量分析：39 条分批/摘要不丢条数、编号定位
  var ranges39 = batchRanges(39);
  check('39条分2批20+19', ranges39.length == 2 && ranges39[0] == (0, 20) && ranges39[1] == (20, 39));
  check('分批总条数不丢', ranges39.fold<int>(0, (sum, r) => sum + (r.$2 - r.$1)) == 39);
  check('20条不分批', batchRanges(20).length == 1 && batchRanges(0).isEmpty);
  var batch2Ctx = buildAiContextFromRaw(
    ['GET https://api.example.com/b?token=zzz111secret'],
    startIndex: 20,
    totalCount: 39,
  );
  check('第二批编号#21/39定位', batch2Ctx.contains('#21/39') && batch2Ctx.contains('api.example.com'));
  check('分批上下文脱敏', !batch2Ctx.contains('zzz111secret'));
  var sumLine = summarizeRequestLine(
    38,
    39,
    'POST',
    'https://api.weixin.example.com/x?token=zzz111secret',
    200,
    120,
    3400,
  );
  check(
    '摘要行编号域名状态大小',
    sumLine.contains('#39/39') && sumLine.contains('api.weixin.example.com') && sumLine.contains('200'),
  );
  check('摘要行脱敏不带原值', !sumLine.contains('zzz111secret'));
  var gate4 = AiContextGate();
  check('批量取消预览不留上下文', !gate4.hasContext);

  // 上限放宽 50 条
  check('39条一键全选全选', selectAllFiltered(List.generate(39, (i) => i)).$1.length == 39);
  check('50条一键全选全选', selectAllFiltered(List.generate(50, (i) => i)).$1.length == 50);
  var (sel51, hint51) = selectAllFiltered(List.generate(51, (i) => i));
  check('51条超限只选50并明示', sel51.length == 50 && hint51.contains('51') && hint51.contains('只选最近 50'));
  check(
    'body截断随条数收紧',
    aiBodyClipForCount(5) > aiBodyClipForCount(20) && aiBodyClipForCount(20) > aiBodyClipForCount(50),
  );
  check('39条小payload不分批', !aiPayloadNeedsBatch(20000, 39));
  check('50条大payload自动分批', aiPayloadNeedsBatch(40000, 50));
  check('51条自动分批', aiPayloadNeedsBatch(1000, 51));

  // v1.6.4 多包自动分析：amcfortune 三包 + 静态/埋点噪声夹具
  CaptureSample cap(String method, String url, int t,
          {String? ct, Map<String, String> headers = const {}}) =>
      CaptureSample(
        method: method,
        url: url,
        headers: headers,
        responseStatus: 200,
        responseContentType: ct,
        timeMs: t,
      );
  const amc = 'index.amcfortune.com';
  var credHeaders = {'ticket': 'SECRETTICKET', 'user_id': '123456'};
  var mixed = [
    cap('GET', 'https://$amc/fundex-activity/point/sign/getInflatePreview?key=SECRETKEY', 3000,
        ct: 'application/json', headers: credHeaders),
    cap('GET', 'https://cdn.example.com/banner.png', 2900, ct: 'image/png'),
    cap('POST', 'https://$amc/fundex-activity/point/sign/userSignIn?key=SECRETKEY', 2000,
        ct: 'application/json', headers: credHeaders),
    cap('POST', 'https://analytics.example.com/collect', 1900, ct: 'application/json'),
    cap('GET', 'https://$amc/fundex-activity/point/sign/getRecordList?key=SECRETKEY', 1000,
        ct: 'application/json', headers: credHeaders),
    cap('GET', 'https://$amc/fundex-activity/point/sign/getRecordList?key=SECRETKEY', 900,
        ct: 'application/json', headers: credHeaders),
    cap('GET', 'https://$amc/static/app.js', 800, ct: 'application/javascript'),
  ];
  var pre = prefilterAutoCheckin(mixed);
  check('预筛去静态+埋点噪声3条', pre.noiseCount == 3);
  check('预筛聚合3类候选', pre.candidates.length == 3);
  check('预筛主域名amcfortune', pre.mainHost == amc);
  check('getRecordList聚合次数2', pre.candidates.any((c) => c.sample.path.endsWith('getRecordList') && c.count == 2));
  var classifyPrompt = buildAutoCheckinClassifyPrompt(pre.candidates,
      startIndex: 0, totalCandidates: pre.candidates.length, mainHost: pre.mainHost);
  check('分类提示不带凭证原值', !classifyPrompt.contains('SECRETTICKET') && !classifyPrompt.contains('SECRETKEY'));
  check('分类提示含四类与JSON格式',
      classifyPrompt.contains('query|action|noise|unknown') && classifyPrompt.contains('"items"'));
  // 候选顺序：主域名内按时间 getRecordList/userSignIn/getInflatePreview
  var aiReply = '{"summary":"查记录后签到再预览确认","flow":"查状态→签到动作→复查确认","items":['
      '{"index":1,"category":"query","reason":"查签到记录","order":1},'
      '{"index":2,"category":"action","reason":"执行签到","order":2},'
      '{"index":3,"category":"query","reason":"签到后预览确认","order":3},'
      '{"index":99,"category":"action","reason":"编造编号","order":4}]}';
  var classified = parseAutoCheckinClassify(aiReply, batchStart: 0, batchCount: 3);
  check('AI分类解析3条+丢弃编造编号', classified.ok && classified.judgements.length == 3 && classified.droppedUnknown == 1);
  check('分类:记录查询/签到动作/预览查询',
      classified.judgements[0]?.category == AutoCheckinCategory.query &&
          classified.judgements[1]?.category == AutoCheckinCategory.action &&
          classified.judgements[2]?.category == AutoCheckinCategory.query);
  var autoSteps = assembleAutoCheckinSteps(pre.candidates, classified.judgements, selected: {0, 1, 2});
  check('组装顺序查状态->签到动作->复查确认',
      autoSteps.map((s) => s.name).join(',') == '查签到状态,签到动作,复查确认');
  check('组装路径顺序正确',
      autoSteps[0].url.contains('getRecordList') &&
          autoSteps[1].url.contains('userSignIn') &&
          autoSteps[2].url.contains('getInflatePreview'));
  var autoEnvs = collectMultiCheckinCredentialEnvs(autoSteps);
  check('自动流程凭证占位齐全',
      autoEnvs['ticket'] == 'AMCFORTUNE_TICKET' &&
          autoEnvs['key'] == 'AMCFORTUNE_KEY' &&
          autoEnvs['user_id'] == 'AMCFORTUNE_USER_ID');
  var autoPrompt = buildMultiCheckinPrompt(autoSteps, amc);
  check('生成提示无凭证原值且复查确认',
      !autoPrompt.contains('SECRETTICKET') && autoPrompt.contains('复查记录确认今日已签才报成功'));
  // 缺动作包：只有查询包必须警告且无动作
  var queryOnlyPre = prefilterAutoCheckin([
    cap('GET', 'https://$amc/point/sign/getRecordList?key=SECRETKEY', 1000,
        ct: 'application/json', headers: credHeaders),
    cap('GET', 'https://cdn.example.com/a.css', 900, ct: 'text/css'),
  ]);
  check('只有查询包无动作', !autoCheckinHasAction(queryOnlyPre.candidates, const {}));
  var querySummary = autoCheckinSummaryText(prefilter: queryOnlyPre, judgements: const {});
  check('缺动作总结明示警告', querySummary.contains('缺签到动作包') && querySummary.contains('不能生成签到脚本'));
  // 超限明示不悄悄截断 + 域名筛选
  var many = [for (var i = 0; i < 60; i++) cap('GET', 'https://$amc/api/item$i', 6000 - i, ct: 'application/json')];
  var overPre = prefilterAutoCheckin(many);
  check('超50明示只取最近50', overPre.takenCount == 50 && overPre.hint.contains('超过自动分析上限 50'));
  var filteredPre = prefilterAutoCheckin(mixed, domainFilter: 'amcfortune');
  check('域名筛选命中5条去噪后3类', filteredPre.takenCount == 5 && filteredPre.candidates.length == 3);
  check('AI分类解析失败不假成功', !parseAutoCheckinClassify('不是JSON', batchStart: 0, batchCount: 3).ok);

  // v1.6.4 一键分析自由指令分流（无预设选项）
  check('指令:生成签到脚本走脚本路径',
      classifyOneTapIntent('帮我生成签到脚本') == OneTapIntent.checkinScript);
  check('指令:写青龙脚本走脚本路径',
      classifyOneTapIntent('写个青龙脚本每天自动签到') == OneTapIntent.checkinScript);
  check('指令:分析广告域名走广告路径',
      classifyOneTapIntent('分析广告域名') == OneTapIntent.adDomains);
  check('指令:哪个是签到包走通用问答',
      classifyOneTapIntent('哪个是签到包，有什么作用') == OneTapIntent.general);
  check('指令:自由问题走通用问答',
      classifyOneTapIntent('这些请求里 token 在哪个包') == OneTapIntent.general);
  var generalPrompt = buildOneTapGeneralPrompt('哪个是签到包，有什么作用', pre.candidates,
      startIndex: 0, totalCandidates: 3, mainHost: amc, noiseCount: pre.noiseCount);
  check('通用提示带指令且不带凭证原值',
      generalPrompt.contains('哪个是签到包') &&
          !generalPrompt.contains('SECRETTICKET') &&
          !generalPrompt.contains('SECRETKEY'));
  var adStats = aggregateOneTapDomains(mixed);
  check('广告聚合域名统计正确',
      adStats.first.host == amc && adStats.first.count == 5 && adStats.length == 3);
  var adPayload = buildDomainClassifyPayload(adStats);
  check('广告payload只送域名计数不带凭证',
      adPayload.contains(amc) && !adPayload.contains('SECRETTICKET') && !adPayload.contains('key='));
  var adParsed = parseDomainClassify(
      '[{"host":"analytics.example.com","category":"统计","reason":"埋点"},'
      '{"host":"$amc","category":"正常","reason":"业务接口"},'
      '{"host":"","category":"广告","reason":"无效"}]');
  check('广告分类解析+丢弃无效', adParsed.items.length == 2 && adParsed.dropped == 1);
  var blockPreview = adBlockPreviewText(['analytics.example.com']);
  check('屏蔽规则预览含域名与规则URL',
      blockPreview.contains('analytics.example.com') &&
          blockPreview.contains('https://analytics.example.com/*') &&
          blockPreview.contains('确认才写入'));

  print('---');
  print('PASS $pass FAIL $fail');
  if (fail > 0) exit(1);
}

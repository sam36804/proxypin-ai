import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/ai/ai_assistant.dart';

void main() {
  group('redactText', () {
    test('脱敏 JSON token/password/数字值', () {
      var out = redactText('{"access_token":"abc123secret","password":"hunter2secret","token":123456789,"name":"ok"}');
      expect(out.contains('abc123secret'), isFalse);
      expect(out.contains('hunter2secret'), isFalse);
      expect(out.contains('123456789'), isFalse);
      expect(out.contains('"name":"ok"'), isTrue);
    });
    test('脱敏 form 首字段/XML/userinfo/路径/signature', () {
      expect(redactText('password=hunter2secret&name=ok').contains('hunter2secret'), isFalse);
      expect(redactText('<root><token>abc123secret</token></root>').contains('abc123secret'), isFalse);
      expect(redactText('https://user:p4ssw0rd@api.example.com/x').contains('p4ssw0rd'), isFalse);
      expect(redactText('https://api.example.com/token/abc123secret/list').contains('abc123secret'), isFalse);
      expect(redactText('https://x.example.com/a?signature=deadbeefcafe&b=2').contains('deadbeefcafe'), isFalse);
      expect(redactText("{'secret':'abc123secret'}").contains('abc123secret'), isFalse);
    });
    test('脱敏 Bearer 与 URL 参数', () {
      var out = redactText('Authorization: Bearer abcdef1234567890 https://x.example.com/a?token=zzz111secret&b=2');
      expect(out.contains('abcdef1234567890'), isFalse);
      expect(out.contains('zzz111secret'), isFalse);
      expect(out.contains('b=2'), isTrue);
    });
    test('脱敏 sk- 与 JWT', () {
      var out = redactText('sk-proj1234567890abcdef eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart');
      expect(out.contains('proj1234567890'), isFalse);
      expect(out.contains('signaturepart'), isFalse);
    });
    test('二进制闸门', () {
      expect(looksBinaryBody('hello', 'image/png'), isTrue);
      expect(looksBinaryBody('{"name":"ok"}', 'application/json'), isFalse);
    });
  });
  group('validateRuleJson', () {
    test('未知枚举拒绝', () {
      expect(
        validateRuleJson({
          'type': 'rewrite',
          'url': 'u',
          'ruleType': 'bogus',
          'items': [
            {'type': 'updateBody'},
          ],
        }),
        isNotNull,
      );
      expect(validateRuleJson({'type': 'block', 'url': 'u', 'blockType': 'bogus'}), isNotNull);
      expect(validateRuleJson({'type': 'bogus', 'url': 'u'}), isNotNull);
    });
    test('合法规则通过', () {
      expect(
        validateRuleJson({'type': 'block', 'url': 'https://*.ad.example.com/*', 'blockType': 'blockRequest'}),
        isNull,
      );
    });
    test('脚本校验与全文预览', () {
      var script = 'async function onResponse(c, r, resp) { /*${'x' * 4000}*/ return resp; }';
      expect(validateAiScript(script), isNull);
      expect(
        describeRule({
          'type': 'script',
          'urls': ['u'],
          'script': script,
        }).contains(script),
        isTrue,
      );
      expect(validateAiScript('async function onRequest(c, r) { c.env.X = "1"; return r; }'), isNotNull);
    });
  });
  group('parseRuleJson', () {
    test('解析纯 JSON', () {
      var r = parseRuleJson('{"type":"block","url":"https://*.ad.example.com/*"}');
      expect(r?['type'], 'block');
    });
    test('无 JSON 返回 null', () {
      expect(parseRuleJson('没有规则'), isNull);
    });
  });
  test('AiProfile maskedKey 与 host', () {
    var p = AiProfile(id: '1', name: 'a', baseUrl: 'https://api.example.com/v1', apiKey: 'sk-123456789', model: 'm');
    expect(p.host, 'api.example.com');
    expect(p.maskedKey.contains('123456'), isFalse);
  });
  test('endpoint 拼接与 http 检测', () {
    var p = AiProfile(id: '1', name: 'a', baseUrl: 'https://x.example.com/v1/', apiKey: '', model: 'm');
    expect(AiClient.endpoint(p), 'https://x.example.com/v1/chat/completions');
    expect(isHttpUrl('http://192.168.1.1/v1'), isTrue);
    expect(isHttpUrl('https://api.example.com/v1'), isFalse);
  });
  test('防自抓锚定', () {
    var pat = RegExp(aiHostPattern('api.example.com'));
    expect(pat.hasMatch('api.example.com'), isTrue);
    expect(pat.hasMatch('api.example.com.evil.com'), isFalse);
  });
  _v160();
  _v162();
  _v163();
  _v164();
}

void _v164() {
  group('v1.6.4 多包自动分析生成签到脚本', () {
    const host = 'index.amcfortune.com';
    CaptureSample cap(String method, String url, int t, {String? ct}) => CaptureSample(
          method: method,
          url: url,
          headers: const {'ticket': 'SECRETTICKET', 'user_id': '123456'},
          responseStatus: 200,
          responseContentType: ct,
          timeMs: t,
        );
    test('预筛去噪声聚合，AI 分类组装查->动作->复查，凭证不外发', () {
      var pre = prefilterAutoCheckin([
        cap('GET', 'https://$host/point/sign/getInflatePreview?key=SECRETKEY', 3000, ct: 'application/json'),
        cap('GET', 'https://cdn.example.com/banner.png', 2900, ct: 'image/png'),
        cap('POST', 'https://$host/point/sign/userSignIn?key=SECRETKEY', 2000, ct: 'application/json'),
        cap('POST', 'https://analytics.example.com/collect', 1900, ct: 'application/json'),
        cap('GET', 'https://$host/point/sign/getRecordList?key=SECRETKEY', 1000, ct: 'application/json'),
      ]);
      expect(pre.noiseCount, 2);
      expect(pre.candidates.length, 3);
      expect(pre.mainHost, host);
      var prompt = buildAutoCheckinClassifyPrompt(pre.candidates,
          startIndex: 0, totalCandidates: 3, mainHost: host);
      expect(prompt.contains('SECRETTICKET'), isFalse);
      expect(prompt.contains('SECRETKEY'), isFalse);
      var classified = parseAutoCheckinClassify(
        '{"summary":"查后签再确认","flow":"查状态→签到动作→复查确认","items":['
        '{"index":1,"category":"query","reason":"查记录","order":1},'
        '{"index":2,"category":"action","reason":"签到","order":2},'
        '{"index":3,"category":"query","reason":"预览","order":3}]}',
        batchStart: 0,
        batchCount: 3,
      );
      expect(classified.ok, isTrue);
      var steps = assembleAutoCheckinSteps(pre.candidates, classified.judgements, selected: {0, 1, 2});
      expect(steps.map((s) => s.name).join(','), '查签到状态,签到动作,复查确认');
      expect(collectMultiCheckinCredentialEnvs(steps)['ticket'], 'AMCFORTUNE_TICKET');
    });
    test('只有查询包：无动作且总结警告不能生成', () {
      var pre = prefilterAutoCheckin([
        cap('GET', 'https://$host/point/sign/getRecordList?key=SECRETKEY', 1000, ct: 'application/json'),
      ]);
      expect(autoCheckinHasAction(pre.candidates, const {}), isFalse);
      expect(autoCheckinSummaryText(prefilter: pre, judgements: const {}).contains('缺签到动作包'), isTrue);
    });
  });
}

void _v163() {
  group('v1.6.3 签到脚本生成质量', () {
    const host = 'index.amcfortune.com';
    Map<String, String> creds() => collectCheckinCredentialEnvs(
          url: 'https://$host/fundex-activity/point/sign/getRecordList?key=SECRETKEY',
          headers: {'ticket': 'SECRETTICKET', 'user_id': '123456', 'pla': 'rr_Android'},
          body: '',
        );
    test('凭证字段全占位：ticket/key/user_id 各自环境变量，原值不进结构', () {
      var envs = creds();
      expect(envs['ticket'], 'AMCFORTUNE_TICKET');
      expect(envs['key'], 'AMCFORTUNE_KEY');
      expect(envs['user_id'], 'AMCFORTUNE_USER_ID');
      var st = buildCheckinStructure(
        method: 'GET',
        url: 'https://$host/fundex-activity/point/sign/getRecordList?key=SECRETKEY',
        headers: {'ticket': 'SECRETTICKET', 'user_id': '123456'},
        body: '',
      );
      expect(st.contains('SECRETTICKET'), isFalse);
      expect(st.contains('SECRETKEY'), isFalse);
      expect(st.contains('AMCFORTUNE_TICKET'), isTrue);
      expect(st.contains('查询类'), isTrue);
    });
    test('接口分类：getRecordList 查询、userSignIn 动作、getInflatePreview 查询', () {
      expect(classifyCheckinEndpoint('GET', 'https://$host/point/sign/getRecordList'),
          CheckinEndpointKind.query);
      expect(classifyCheckinEndpoint('POST', 'https://$host/point/sign/userSignIn'),
          CheckinEndpointKind.action);
      expect(classifyCheckinEndpoint('GET', 'https://$host/point/sign/getInflatePreview'),
          CheckinEndpointKind.query);
    });
    test('只有查询包：提示词警告缺动作包且禁止报签到成功', () {
      var prompt = buildCheckinPrompt('结构', host,
          credentialEnvs: creds(), kind: CheckinEndpointKind.query);
      expect(prompt.contains('缺签到动作包'), isTrue);
      expect(prompt.contains('只能查记录'), isTrue);
      expect(prompt.contains('AMCFORTUNE_KEY'), isTrue);
      expect(prompt.contains('禁止留 *** 占位'), isTrue);
      expect(prompt.contains('禁止仅凭'), isTrue);
    });
    test('校验拦截：*** 残留/清单外变量/成功判定过宽/查询包报成功', () {
      var bad = '# cron: 0 8 * * *\n# new Env("x")\nimport os, requests\n'
          'k = "***"  # TODO: 按实际填写\n'
          't = os.environ.get("AMCFORTUNE_TICKET", "")\n'
          'success_words = ("签到成功", "成功", "success")\n'
          'print("签到成功" if contains_any(raw, success_words) else raw)\n';
      var problems = validateCheckinScript(bad, host, credentialEnvs: creds(), queryOnly: true);
      expect(problems.any((e) => e.contains('***')), isTrue);
      expect(problems.any((e) => e.contains('AMCFORTUNE_KEY')), isTrue);
      expect(problems.any((e) => e.contains('成功判定过宽')), isTrue);
      expect(problems.any((e) => e.contains('不得报签到成功')), isTrue);
      var extra = validateCheckinScript(
          '# cron: 0 8 * * *\n# new Env("x")\nimport os, requests\n'
          'a=os.environ.get("AMCFORTUNE_TICKET","")\nb=os.environ.get("AMCFORTUNE_KEY","")\n'
          'c=os.environ.get("AMCFORTUNE_USER_ID","")\nd=os.environ.get("OTHER_SECRET","")\n',
          host, credentialEnvs: creds());
      expect(extra.any((e) => e.contains('清单外')), isTrue);
    });
    test('多包顺序与凭证并集：查->判->动作->复查，openid/signature 占位、nonce 不占位', () {
      CheckinStep step(String method, String path, int t) => CheckinStep(
            name: path,
            method: method,
            url: 'https://$host$path?key=SECRETKEY',
            headers: {'ticket': 'SECRETTICKET', 'user_id': '1', 'openid': 'SECRETOID',
              'signature': 'SECRETSIG', 'nonce': '123', 'timestamp': '123'},
            body: '',
            timeMs: t,
          );
      var steps = [
        step('GET', '/point/sign/getRecordList', 1),
        step('POST', '/point/sign/userSignIn', 2),
        step('GET', '/point/sign/getInflatePreview', 3),
      ];
      var envs = collectMultiCheckinCredentialEnvs(steps);
      expect(envs['openid'], 'AMCFORTUNE_OPENID');
      expect(envs['signature'], 'AMCFORTUNE_SIGNATURE');
      expect(envs.containsKey('nonce'), isFalse);
      expect(envs.containsKey('timestamp'), isFalse);
      expect(checkinStepsHaveAction(steps), isTrue);
      expect(checkinStepsHaveAction([steps.first]), isFalse);
      var prompt = buildMultiCheckinPrompt(steps, host);
      expect(prompt.contains('SECRETSIG'), isFalse);
      expect(prompt.contains('先发查询类接口查记录判今日是否已签'), isTrue);
      expect(prompt.contains('复查记录确认今日已签才报成功'), isTrue);
      expect(prompt.contains('不要编造签名'), isTrue);
      var queryPrompt = buildMultiCheckinPrompt([steps.first], host);
      expect(queryPrompt.contains('缺签到动作包'), isTrue);
    });
  });
}

void _v162() {
  group('v1.6.2 AI 自然语言过滤', () {
    test('摘要脱敏：参数只留名、路径 token 不出现', () {
      var line = filterSummaryLine(
        index: 0,
        total: 3,
        method: 'GET',
        url: 'https://api.example.com/token/SECRET123456/list?token=SECRET123456&page=2',
        statusCode: 200,
        responseContentType: 'application/json; charset=utf-8',
        responseBodySize: 123,
      );
      expect(line.contains('SECRET123456'), isFalse);
      expect(line.contains('token'), isTrue); // 参数名保留
      expect(line.contains('page'), isTrue);
      expect(line.contains('application/json'), isTrue);
      expect(line.startsWith('#1/3 GET api.example.com'), isTrue);
    });
    test('提示含指令/全局编号/JSON 格式', () {
      var p = buildAiFilterPrompt('过滤没用的包', ['#51/60 GET a.com/x 状态:200'], total: 60);
      expect(p.contains('过滤没用的包'), isTrue);
      expect(p.contains('#51/60'), isTrue);
      expect(p.contains('"keep"'), isTrue);
    });
    test('编号校验：未知/重复/冲突丢弃计数，未判定默认保留', () {
      var r = parseAiFilterResult(
        '{"keep":[1,2,2,99,"x"],"hide":[3,2,4],"keepReason":"接口","hideReason":"图片"}',
        batchStart: 0,
        batchCount: 5,
      );
      expect(r.ok, isTrue);
      expect(r.keep, {0, 1, 4}); // #5 未判定默认保留
      expect(r.hide, {2, 3});
      expect(r.droppedUnknown, 2); // 99 与 x
      expect(r.droppedDuplicate, 1);
      expect(r.droppedConflict, 1); // #2 两边都有，按 keep
      expect(r.unjudged, 1);
    });
    test('分批范围外编号丢弃（第二批只认本批）', () {
      var r = parseAiFilterResult('{"keep":[51,1],"hide":[52]}', batchStart: 50, batchCount: 10);
      expect(r.keep.contains(50), isTrue);
      expect(r.droppedUnknown, 1);
      expect(r.hide, {51});
      expect(r.unjudged, 8);
    });
    test('异常回复 error 不假成功', () {
      expect(parseAiFilterResult('我觉得都保留', batchStart: 0, batchCount: 3).ok, isFalse);
      expect(parseAiFilterResult('{"keep":[1]}', batchStart: 0, batchCount: 3).ok, isFalse);
      expect(parseAiFilterResult('{"keep":', batchStart: 0, batchCount: 3).ok, isFalse);
    });
    test('分批区间 120 条每批 50 不丢条', () {
      var ranges = batchRanges(120, batchSize: aiBatchLimit);
      expect(ranges, [(0, 50), (50, 100), (100, 120)]);
    });
    test('合并各批，任一批失败整体失败', () {
      var a = parseAiFilterResult('{"keep":[1],"hide":[2]}', batchStart: 0, batchCount: 2);
      var b = parseAiFilterResult('{"keep":[3],"hide":[4]}', batchStart: 2, batchCount: 2);
      var m = mergeAiFilterResults([a, b]);
      expect(m.keep, {0, 2});
      expect(m.hide, {1, 3});
      var bad = parseAiFilterResult('nope', batchStart: 0, batchCount: 2);
      expect(mergeAiFilterResults([a, bad]).ok, isFalse);
    });
    test('过滤状态只隐藏不删，清除恢复全部', () {
      var st = AiFilterState();
      expect(st.visibleIds(['a', 'b', 'c']), ['a', 'b', 'c']);
      st.apply({'b'}, '只留接口');
      expect(st.active, isTrue);
      expect(st.visibleIds(['a', 'b', 'c']), ['b']);
      expect(st.isVisible('a'), isFalse);
      st.clear();
      expect(st.active, isFalse);
      expect(st.visibleIds(['a', 'b', 'c']), ['a', 'b', 'c']);
    });
  });
}

void _v160() {
  group('v1.6.0 域名统计/签到脚本', () {
    test('广告特征判定不误伤 admin/download', () {
      expect(isAdSuspectHost('ads.example.com'), isTrue);
      expect(isAdSuspectHost('admin.example.com'), isFalse);
      expect(isAdSuspectHost('api.example.com'), isFalse);
    });
    test('域名聚合次数/流量/状态', () {
      var s = aggregateDomains([DomainSample('a.com', 10, 200), DomainSample('a.com', 5, 500)]);
      expect(s.first.count, 2);
      expect(s.first.bytes, 15);
    });
    test('签到结构脱敏与环境变量占位', () {
      var st = buildCheckinStructure(
          method: 'POST', url: 'https://api.example.com/sign?token=SECRET123',
          headers: {'Authorization': 'Bearer SECRET123'}, body: '{"token":"SECRET123"}');
      expect(st.contains('SECRET123'), isFalse);
      expect(checkinEnvName('api.example.com'), 'EXAMPLE_CHECKIN_TOKEN');
    });
  });
}

void multiCheckinTests() {
  group('multi checkin', () {
    CheckinStep step(String name, int t) => CheckinStep(
          name: name,
          method: 'POST',
          url: 'https://api.example.com/x?token=SECRET123456',
          headers: {'Authorization': 'Bearer SECRET123456'},
          body: '{"token":"SECRET123456"}',
          responseStatus: 200,
          responseBody: '{"data":{"id":7}}',
          timeMs: t,
        );
    test('多包脱敏/顺序/变量传递/超限', () {
      var (sorted, _) = prepareCheckinSteps([step('做任务1', 2), step('签到', 1)]);
      expect(sorted.first.name, '签到');
      var prompt = buildMultiCheckinPrompt(sorted, 'api.example.com');
      expect(prompt.contains('SECRET123456'), isFalse);
      expect(prompt.contains('context'), isTrue);
      var (capped, hint) = prepareCheckinSteps(List.generate(25, (i) => step('s$i', i)));
      expect(capped.length, 20);
      expect(hint.contains('超过'), isTrue);
    });
  });

  group('v1.6.5 截断防护与噪声剔除', () {
    test('def+注释处截断被拦', () {
      var truncated = '# cron: 0 8 * * *\n# new Env("x 签到")\nimport requests\n'
          'def step_confirm(ctx):\n    # 接口用途: 复查\n    # 关键参数: key；';
      var probs = validateCheckinScript(truncated, 'x.example.com');
      expect(probs.any((e) => e.contains('截断') || e.contains('函数体')), isTrue);
      expect(probs.any((e) => e.contains('__main__')), isTrue);
      expect(looksTruncatedScript(truncated), isTrue);
      expect(looksTruncatedScript('x=1', finishReason: 'length'), isTrue);
    });
    test('mmtls/非HTTP噪声剔除，签到包保留', () {
      CaptureSample s(String m, String u) => CaptureSample(method: m, url: u, responseStatus: 200);
      expect(captureNoiseReason(s('POST', 'https://szshort.weixin.qq.com/mmtls/abc')), isNotNull);
      expect(captureNoiseReason(s('CONNECT', 'https://example.com:443')), isNotNull);
      expect(captureNoiseReason(s('POST', 'https://index.amcfortune.com/point/sign/userSignIn')), isNull);
    });
  });
}

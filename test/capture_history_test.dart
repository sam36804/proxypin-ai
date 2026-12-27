import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/storage/capture_history_logic.dart';

Map entry(String id, String url, {String? body, int status = 200}) => {
      '_id': id,
      'request': {
        'method': 'GET',
        'url': url,
        'headers': [
          {'name': 'Cookie', 'value': 'sid=secret'}
        ],
        'postData': {'text': body ?? ''},
      },
      'response': {
        'status': status,
        'headers': [],
        'content': {'text': body ?? 'ok'},
      },
    };

void main() {
  group('capture history', () {
    test('保存恢复往返同id去重保留最新', () {
      var r = parseHistoryLines([
        encodeHistoryLine(entry('a', 'https://x.example.com/1', status: 0)),
        encodeHistoryLine(entry('b', 'https://y.example.com/2')),
        encodeHistoryLine(entry('a', 'https://x.example.com/1', status: 200)),
      ]);
      expect(r.entries.length, 2);
      expect(r.entries.last['response']['status'], 200);
    });
    test('损坏条目容错', () {
      var r = parseHistoryLines(
          ['not json', '{"foo":1}', encodeHistoryLine(entry('c', 'https://z.example.com/')), '{"request":{}}']);
      expect(r.entries.length, 1);
      expect(r.skipped, 3);
    });
    test('条数与大小上限淘汰最旧', () {
      var many = List.generate(10, (i) => encodeHistoryLine(entry('id$i', 'https://e.example.com/$i')));
      expect(parseHistoryLines(many, maxEntries: 3).entries.first['_id'], 'id7');
      var big = List.generate(5, (i) => entry('b$i', 'https://e.example.com/$i', body: 'x' * 1000));
      var capped = capHistoryEntries(big, maxBytes: 2500);
      expect(capped.last['_id'], 'b4');
      expect(capped.length, lessThan(5));
    });
    test('body截断标注', () {
      var har = entry('t', 'https://e.example.com/', body: 'y' * 5000);
      expect(truncateHarBodies(har, maxBodyChars: 1000), isTrue);
      expect(har['_historyTruncated'], isTrue);
      expect((har['request']['postData']['text'] as String).contains('已截断'), isTrue);
    });
  });
}

// 抓包历史自动保存：退出/被杀后重开恢复到请求列表。
// JSONL 增量追加（防抖 2 秒，响应到达补写同 _id，恢复时去重保留最新）；
// 超条数/大小上限时原子重写压缩。历史含 token/Cookie 明文，只存应用私有目录。
import 'dart:async';
import 'dart:io';

import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/util/logger.dart';
import 'package:proxypin/storage/capture_history_logic.dart';
import 'package:proxypin/storage/path.dart';
import 'package:proxypin/utils/atomic_file.dart';
import 'package:proxypin/utils/har.dart';
import 'package:proxypin/utils/listenable_list.dart';

export 'capture_history_logic.dart';

class CaptureHistoryStore extends ListenerListEvent<HttpRequest> {
  static final CaptureHistoryStore instance = CaptureHistoryStore._();
  CaptureHistoryStore._();

  Configuration? _configuration;
  ListenableList<HttpRequest>? _container;
  File? _file;
  Timer? _timer;
  final Map<String, HttpRequest> _pending = {};
  bool _restoring = false;
  bool _rewriting = false;

  int restoredCount = 0;
  int skippedCount = 0;
  int storedCount = 0;
  int storedBytes = 0;
  String? lastError;

  /// 清空历史时同步清界面列表（由移动端注入，避免循环依赖）。
  void Function()? onClearUi;

  /// 恢复完成后通知界面把条目加进列表视图（容器已先行加入）。
  void Function(List<HttpRequest> requests)? onRestored;

  bool get enabled => _configuration?.autoSaveHistory ?? true;

  Future<File> _historyFile() async => _file ??= await Paths.getPath('capture_history.jsonl');

  /// 启动时恢复历史到请求列表，并挂监听自动保存。返回恢复条数。
  Future<int> restore(Configuration configuration, ListenableList<HttpRequest> container) async {
    _configuration = configuration;
    _container = container;
    container.addListener(this);
    if (!enabled) return 0;
    try {
      var file = await _historyFile();
      if (!await file.exists() || await file.length() == 0) return 0;
      var result = parseHistoryLines(await file.readAsLines());
      skippedCount = result.skipped;
      var requests = <HttpRequest>[];
      for (var entry in result.entries) {
        try {
          requests.add(Har.toRequest(entry));
        } catch (e) {
          skippedCount++;
          logger.e('历史记录单条恢复失败，已跳过', error: e);
        }
      }
      _restoring = true;
      container.addAll(requests);
      _restoring = false;
      restoredCount = requests.length;
      if (requests.isNotEmpty) onRestored?.call(requests);
      storedCount = requests.length;
      storedBytes = await file.length();
      // 文件含重复补写/坏行时顺手压缩，保证占用与上限口径一致
      if (result.skipped > 0 || storedBytes > captureHistoryMaxBytes) {
        await _rewriteAll();
      }
      return restoredCount;
    } catch (e) {
      _restoring = false;
      lastError = e.toString();
      logger.e('历史记录恢复失败', error: e);
      return 0;
    }
  }

  /// 记录一条请求（响应到达后再次调用会补写最新状态，恢复时去重）。
  void record(HttpRequest request) {
    if (!enabled || _restoring) return;
    _pending[request.requestId] = request;
    _timer?.cancel();
    _timer = Timer(const Duration(seconds: 2), () => unawaited(flush()));
  }

  Future<void> flush() async {
    _timer?.cancel();
    if (_pending.isEmpty || !enabled) return;
    var batch = _pending.values.toList();
    _pending.clear();
    try {
      var file = await _historyFile();
      var sink = file.openWrite(mode: FileMode.append);
      for (var request in batch) {
        var har = Har.toHar(request);
        truncateHarBodies(har);
        sink.writeln(encodeHistoryLine(har));
      }
      await sink.flush();
      await sink.close();
      storedBytes = await file.length();
      storedCount += batch.length;
      lastError = null;
      if (storedCount > captureHistoryMaxEntries || storedBytes > captureHistoryMaxBytes) {
        await _rewriteAll();
      }
    } catch (e) {
      lastError = e.toString();
      logger.e('历史记录保存失败', error: e);
    }
  }

  /// 按当前列表原子重写（删除/清空列表、超限压缩时用）。
  Future<void> _rewriteAll() async {
    if (_rewriting || _container == null) return;
    _rewriting = true;
    try {
      var entries = _container!.source.map((r) {
        var har = Har.toHar(r);
        truncateHarBodies(har);
        return har;
      }).toList();
      entries = capHistoryEntries(entries);
      var file = await _historyFile();
      await writeStringAtomic(file, entries.map(encodeHistoryLine).join('\n') + (entries.isEmpty ? '' : '\n'));
      storedCount = entries.length;
      storedBytes = await file.length();
      lastError = null;
    } catch (e) {
      lastError = e.toString();
      logger.e('历史记录重写失败', error: e);
    } finally {
      _rewriting = false;
    }
  }

  void _scheduleRewrite() {
    if (!enabled || _restoring) return;
    _pending.clear();
    _timer?.cancel();
    _timer = Timer(const Duration(seconds: 2), () => unawaited(_rewriteAll()));
  }

  /// 清空历史：文件真删 + 界面列表清空。
  Future<bool> clearHistory() async {
    _timer?.cancel();
    _pending.clear();
    try {
      var file = await _historyFile();
      if (await file.exists()) await file.delete();
      storedCount = 0;
      storedBytes = 0;
      restoredCount = 0;
      lastError = null;
      _restoring = true;
      onClearUi?.call();
      _restoring = false;
      return !await file.exists();
    } catch (e) {
      _restoring = false;
      lastError = e.toString();
      logger.e('清空历史记录失败', error: e);
      return false;
    }
  }

  Future<void> refreshUsage() async {
    try {
      var file = await _historyFile();
      storedBytes = await file.exists() ? await file.length() : 0;
    } catch (_) {}
  }

  @override
  void onAdd(HttpRequest item) => record(item);

  @override
  void onRemove(HttpRequest item) => _scheduleRewrite();

  @override
  void onBatchRemove(List<HttpRequest> items) => _scheduleRewrite();

  @override
  void clear(List<HttpRequest> items) => _scheduleRewrite();
}

import 'package:flutter/material.dart';
import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/storage/capture_history.dart';
import 'package:proxypin/ui/component/widgets.dart';

/// 抓包历史记录设置：自动保存开关、占用/上限、清空。
class CaptureHistoryPage extends StatefulWidget {
  const CaptureHistoryPage({super.key});

  @override
  State<CaptureHistoryPage> createState() => _CaptureHistoryPageState();
}

class _CaptureHistoryPageState extends State<CaptureHistoryPage> {
  Configuration? _configuration;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    Configuration.instance.then((c) async {
      await CaptureHistoryStore.instance.refreshUsage();
      if (mounted) setState(() => _configuration = c);
    });
  }

  String _size(int bytes) =>
      bytes >= 1024 * 1024 ? '${(bytes / 1024 / 1024).toStringAsFixed(1)} MB' : '${(bytes / 1024).toStringAsFixed(1)} KB';

  Future<void> _clear() async {
    var confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('清空历史记录？'),
        content: const Text('将删除已保存的全部抓包历史和当前请求列表，删了不能恢复。'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          TextButton(onPressed: () => Navigator.pop(context, true), child: const Text('清空')),
        ],
      ),
    );
    if (confirm != true || !mounted) return;
    setState(() => _busy = true);
    var ok = await CaptureHistoryStore.instance.clearHistory();
    if (!mounted) return;
    setState(() => _busy = false);
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(ok ? '历史记录已清空' : '清空失败，请重试')));
  }

  @override
  Widget build(BuildContext context) {
    var store = CaptureHistoryStore.instance;
    var configuration = _configuration;
    return Scaffold(
      appBar: AppBar(title: const Text('历史记录', style: TextStyle(fontSize: 16)), centerTitle: true),
      body: ListView(
        padding: const EdgeInsets.all(12),
        children: [
          Card(
            child: Column(children: [
              ListTile(
                title: const Text('自动保存抓包历史'),
                subtitle: const Text('退出或被杀后重开，自动恢复到请求列表', style: TextStyle(fontSize: 12)),
                trailing: configuration == null
                    ? const SizedBox(width: 24, height: 24, child: CircularProgressIndicator(strokeWidth: 2))
                    : SwitchWidget(
                        value: configuration.autoSaveHistory,
                        scale: 0.8,
                        onChanged: (value) {
                          setState(() => configuration.autoSaveHistory = value);
                          configuration.flushConfig();
                        },
                      ),
              ),
              const Divider(height: 0, thickness: 0.3),
              ListTile(
                title: const Text('当前占用'),
                subtitle: Text(
                    '约 ${store.storedCount} 条 / ${_size(store.storedBytes)}（上限 $captureHistoryMaxEntries 条或 ${_size(captureHistoryMaxBytes)}，超限自动淘汰最旧；单个 body 超 ${_size(captureHistoryMaxBodyChars)} 截断保存并标注）',
                    style: const TextStyle(fontSize: 12)),
              ),
              if (store.restoredCount > 0)
                ListTile(
                  title: const Text('本次启动已恢复'),
                  subtitle: Text('${store.restoredCount} 条历史抓包${store.skippedCount > 0 ? '，跳过损坏 ${store.skippedCount} 条' : ''}',
                      style: const TextStyle(fontSize: 12)),
                ),
              if (store.lastError != null)
                ListTile(
                  title: const Text('最近保存/恢复异常'),
                  subtitle: Text(store.lastError!, style: const TextStyle(fontSize: 12)),
                ),
            ]),
          ),
          const SizedBox(height: 12),
          const Card(
            child: ListTile(
              leading: Icon(Icons.warning_amber_outlined),
              title: Text('安全提示'),
              subtitle: Text('历史抓包含 token/Cookie 等明文，只保存在应用私有目录、不进系统备份。root 或拿到手机的人可能读到，不用时请清空。',
                  style: TextStyle(fontSize: 12)),
            ),
          ),
          const SizedBox(height: 16),
          FilledButton.tonalIcon(
            onPressed: _busy ? null : _clear,
            icon: const Icon(Icons.delete_outline),
            label: const Text('清空历史记录'),
          ),
        ],
      ),
    );
  }
}

// 原子写文件：先写同目录临时文件并 flush，再 rename 覆盖。
// 失败时原文件保持不变、临时文件清理，不留孤儿文件。
import 'dart:io';

Future<void> writeStringAtomic(File file, String content) async {
  await file.parent.create(recursive: true);
  var tmp = File('${file.path}.tmp.${DateTime.now().microsecondsSinceEpoch}');
  try {
    await tmp.writeAsString(content, flush: true);
    await tmp.rename(file.path);
  } catch (_) {
    try {
      if (await tmp.exists()) await tmp.delete();
    } catch (_) {}
    rethrow;
  }
}

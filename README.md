# PhotoKano PSP 简体中文 AI 汉化项目

这是 PSP 版《写真女友 / PhotoKano》的简体中文 AI 辅助汉化工程公开仓库整理版。文本翻译、批量审校和残留排查大量使用 AI 辅助完成，并经过人工术语统一、固定槽 QA 和实机测试反馈修正。

本仓库参考 `miraspectum/PhotoKano-Kiss` 的公开项目组织方式：把需求、补丁流程、校验信息、故障排查和支持说明放在仓库中，但不发布完整游戏镜像或商业资源。

## 当前状态

- 项目性质：AI 辅助汉化，人工测试与术语审校。
- 最终测试包：`PhotoKano_FULL_FINAL_CHS_20260702.iso`
- 最终 ISO SHA-256：`965ECD955938621C8C5CB7870BE3916198B3A6F7901D20EB91DC6FB36EFB4D2D`
- 原始 ISO SHA-256：`535DF0446168F3B2A11C0DC0309AA030719E9AEE34E7C3C9CA58FC79AC82F075`
- DATA1 最终候选 SHA-256：`C6AB54705B3D840280037825EC11DE56E0FEC8016D71E737BA1A7FFBD3AD3B9F`

## 已通过验证

- `PASS_BM_FINAL_TEXT_RESIDUAL_AUDIT`
- `PASS_BM_DARLING_DATCHAN_CONTEXT_AUDIT`
- `PASS_BM_ISO_SYSTEM_AUDIT`
- `PASS_COMBINED_DATA1_STATIC`
- `PASS_ISO_FILE_REPLACEMENT`

## 仓库内容

- `docs/FINAL_RELEASE_CHECKS.md`：最终包校验和测试范围。
- `docs/TECHNICAL_NOTES.md`：DATA1、EBOOT、字库映射、运行时文本和 UI 图片处理经验。
- `docs/TERMINOLOGY.md`：公开版术语说明，避免人名和昵称漂移。
- `docs/CLEANUP_POLICY.md`：构建产物保留/删除边界。
- `metadata/final_release_manifest_sanitized.json`：去除本机绝对路径后的最终包 manifest。
- `tools/`：汉化工程中可公开的脚本副本。
- `patches/`：预留给 xdelta 或其他二进制差分补丁。当前本机没有 `xdelta3`，所以未生成补丁文件。

## 不包含的内容

本仓库不包含：

- 原始 ISO
- 重建后的完整 ISO
- DATA*.DNS / 解密后的 DATA 文件
- 解包得到的商业图片、声音、模型、脚本全文
- PPSSPP 存档或用户个人测试数据

## 本地生成补丁建议

安装 `xdelta3` 后，可在私有工作区中生成标准差分补丁：

```powershell
xdelta3 -e -s .\pa-phkano.iso .\localization_assets\builds\final_release\PhotoKano_FULL_FINAL_CHS_20260702.iso .\patches\PhotoKano_PSP_CHS_20260702.xdelta
```

应用补丁示例：

```powershell
xdelta3 -d -s .\pa-phkano.iso .\patches\PhotoKano_PSP_CHS_20260702.xdelta .\PhotoKano_FULL_FINAL_CHS_20260702.iso
```

生成后必须比对 SHA-256 是否为：

```text
965ECD955938621C8C5CB7870BE3916198B3A6F7901D20EB91DC6FB36EFB4D2D
```

## 鸣谢

项目组织方式参考了 PhotoKano Kiss 多语言翻译项目的公开 README 结构。

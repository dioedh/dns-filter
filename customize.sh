#!/system/bin/sh
# DNS Filter - 安装预处理
SKIPUNZIP=1

[ "$ARCH" = "arm64" ] || abort "! 仅支持 arm64 设备，当前架构：$ARCH"

unzip -o "$ZIPFILE" 'module.prop' 'action.sh' 'service.sh' 'boot.sh' 'zz-dnsfilter.sh' 'uninstall.sh' 'verify.sh' '使用说明.txt' 'bin/*' 'panel/*' 'config.default/*' -d "$MODPATH" >/dev/null 2>&1 \
  || abort "! 解包失败，请检查 zip 完整性"

# 清掉旧的 webroot：KernelSU/APatch 见到 webroot/index.html 就会在模块卡片上
# 生成一个 WebUI 入口，那个入口跑不了本模块的 CGI 接口（只会白屏乱码）。
# 面板只留面具「操作」按钮这一条路，所以旧目录必须删干净。
rm -rf "$MODPATH/webroot"

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in action.sh service.sh boot.sh zz-dnsfilter.sh uninstall.sh verify.sh bin/rulec.sh bin/panel-ttl.sh panel/api.sh panel/cgi-bin/api; do
  [ -f "$MODPATH/$f" ] && set_perm "$MODPATH/$f" 0 0 0755
done

# mosdns 二进制校验
if [ -s "$MODPATH/bin/mosdns" ]; then
  head -c 4 "$MODPATH/bin/mosdns" | grep -q ELF || ui_print "! bin/mosdns 不是 ELF 文件，运行时可能失败"
  set_perm "$MODPATH/bin/mosdns" 0 0 0755
else
  ui_print "! bin/mosdns 缺失：模块可安装，但 DNS 服务无法启动"
  ui_print "  请把 arm64 静态 mosdns 放进 bin/mosdns 后重新打包"
fi

# 运行时数据目录与模块目录分离，模块升级不覆盖用户配置
DATA=/data/adb/dns-filter
umask 022   # 必须显式设：adb/su 侧 umask 常见 000，目录会直接建成 777
mkdir -p "$DATA/config" "$DATA/rules" "$DATA/run" "$DATA/log"
if [ ! -f "$DATA/config/switches.conf" ]; then
  cp -af "$MODPATH/config.default/." "$DATA/config/" 2>/dev/null
  ui_print "- 已初始化配置模板到 $DATA/config"
else
  ui_print "- 保留已有配置：$DATA/config"
fi

chmod 755 "$DATA" "$DATA/log" "$DATA/rules" 2>/dev/null
chmod 700 "$DATA/run" 2>/dev/null
chmod 644 "$DATA/config/"*.txt "$DATA/config/"*.conf "$DATA/config/"*.toml 2>/dev/null

# 开机自启：投放 Magisk service.d 入口（与模块自带 service.sh 互为双保险）
SD=/data/adb/service.d
mkdir -p "$SD"
if [ -f "$MODPATH/boot.sh" ]; then
  cp -af "$MODPATH/boot.sh" "$SD/dns-filter-boot.sh"
  set_perm "$SD/dns-filter-boot.sh" 0 0 0755
  ui_print "- 已投放开机自启入口 service.d/dns-filter-boot.sh"
fi
# 二级兜底守护：只在模块看门狗不在时拉起 service.sh，不碰 mosdns 进程与 iptables
if [ -f "$MODPATH/zz-dnsfilter.sh" ]; then
  cp -af "$MODPATH/zz-dnsfilter.sh" "$SD/zz-dnsfilter.sh"
  set_perm "$SD/zz-dnsfilter.sh" 0 0 0755
  ui_print "- 已投放兜底守护 service.d/zz-dnsfilter.sh"
fi

ui_print "- 安装完成，重启后生效"
ui_print "- 配置面板：在面具模块页点「操作」按钮即可打开"

// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * focaltech_fp_mock: /dev/focaltech_fp without hardware, for the qemu bench.
 * Same ioctl ABI as drivers/input/misc/focaltech_fp (focaltech_fp.h); a finger
 * touch is injected by writing to /sys/class/misc/focaltech_fp/touch.
 *
 * Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#include <linux/compat.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "focaltech_fp.h"

static DECLARE_WAIT_QUEUE_HEAD(mock_wq);
static struct fasync_struct *mock_async;
static unsigned int mock_events;
static int mock_event_type = FF_EVENT_POLL;
static int mock_log_level;
static struct ff_driver_config mock_cfg;
static char mock_vendor[FF_HAL_VERSION_LEN];
static struct miscdevice mock_misc;

static void mock_post(unsigned int ev)
{
	mock_events |= ev;
	wake_up_interruptible(&mock_wq);
	if (mock_async)
		kill_fasync(&mock_async, SIGIO, POLL_IN);
}

static long mock_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	int ev;

	pr_info("focaltech_fp_mock: ioctl nr 0x%02x dir %u size %u\n", _IOC_NR(cmd),
		_IOC_DIR(cmd), _IOC_SIZE(cmd));
	switch (cmd) {
	case FF_IOC_INIT_DRIVER:
	case FF_IOC_FREE_DRIVER:
	case FF_IOC_RESET_DEVICE:
	case FF_IOC_RESET_DEVICE_HL:
	case FF_IOC_ENABLE_IRQ:
	case FF_IOC_DISABLE_IRQ:
	case FF_IOC_ENABLE_SPI_CLK:
	case FF_IOC_DISABLE_SPI_CLK:
	case FF_IOC_ENABLE_POWER:
	case FF_IOC_DISABLE_POWER:
	case FF_IOC_WAKELOCK_ACQUIRE:
	case FF_IOC_WAKELOCK_RELEASE:
	case FF_IOC_UNPROBE:
		return 0;
	case FF_IOC_REPORT_KEY_EVENT: {
		struct ff_key_event kev;

		if (copy_from_user(&kev, uarg, sizeof(kev)))
			return -EFAULT;
		pr_info("focaltech_fp_mock: key %u = %d\n", kev.code, kev.value);
		return 0;
	}
	case FF_IOC_SYNC_CONFIG:
		if (copy_from_user(&mock_cfg, uarg, sizeof(mock_cfg)))
			return -EFAULT;
		mock_log_level = mock_cfg.log_level;
		pr_info("focaltech_fp_mock: config: fasync %u spidev %u log %d keys %d/%d/%d/%d click %d dbl %d long %d sim %d\n",
			mock_cfg.enable_fasync, mock_cfg.enable_spidev, mock_cfg.log_level,
			mock_cfg.keycode_nav_left, mock_cfg.keycode_nav_right,
			mock_cfg.keycode_nav_up, mock_cfg.keycode_nav_down, mock_cfg.keycode_click,
			mock_cfg.keycode_double_click, mock_cfg.keycode_long_press,
			mock_cfg.keycode_simulation);
		return 0;
	case FF_IOC_GET_VERSION: {
		char ver[FF_DRV_VERSION_LEN] = "v2.1.2-mock";

		return copy_to_user(uarg, ver, sizeof(ver)) ? -EFAULT : 0;
	}
	case FF_IOC_SET_VENDOR_INFO:
		if (copy_from_user(mock_vendor, uarg, sizeof(mock_vendor) - 1))
			return -EFAULT;
		mock_vendor[sizeof(mock_vendor) - 1] = 0;
		pr_info("focaltech_fp_mock: vendor info '%s'\n", mock_vendor);
		return 0;
	case FF_IOC_SET_LOGLEVEL:
		return copy_from_user(&mock_log_level, uarg, sizeof(int)) ? -EFAULT : 0;
	case FF_IOC_GET_LOGLEVEL:
		return copy_to_user(uarg, &mock_log_level, sizeof(int)) ? -EFAULT : 0;
	case FF_IOC_GET_FEATURE: {
		struct ff_feature f = {
			.ver = 0x0101, .fbs_power_const = 1, .fbs_wakelock = 1,
			.fbs_screen_onoff = 1, .fbs_pollevt = 1, .fbs_reset_hl = 1,
			.fbs_spiclk = 1,
		};

		return copy_to_user(uarg, &f, sizeof(f)) ? -EFAULT : 0;
	}
	case FF_IOC_SET_EVENT_TYPE:
		return copy_from_user(&mock_event_type, uarg, sizeof(int)) ? -EFAULT : 0;
	case FF_IOC_GET_EVENT_TYPE:
		return copy_to_user(uarg, &mock_event_type, sizeof(int)) ? -EFAULT : 0;
	case FF_IOC_GET_EVENT_INFO:
		ev = mock_events;
		mock_events = 0;
		return copy_to_user(uarg, &ev, sizeof(ev)) ? -EFAULT : 0;
	default:
		return -ENOTTY;
	}
}

static __poll_t mock_poll(struct file *filp, poll_table *wait)
{
	poll_wait(filp, &mock_wq, wait);
	return READ_ONCE(mock_events) ? EPOLLIN | EPOLLRDNORM : 0;
}

static int mock_fasync(int fd, struct file *filp, int on)
{
	return fasync_helper(fd, filp, on, &mock_async);
}

static int mock_release(struct inode *inode, struct file *filp)
{
	return mock_fasync(-1, filp, 0);
}

static const struct file_operations mock_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = mock_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.poll = mock_poll,
	.fasync = mock_fasync,
	.release = mock_release,
};

static ssize_t touch_store(struct device *dev, struct device_attribute *attr,
			   const char *buf, size_t count)
{
	mock_post(FF_POLLEVT_INTERRUPT);
	return count;
}
static DEVICE_ATTR_WO(touch);

static ssize_t screen_store(struct device *dev, struct device_attribute *attr,
			    const char *buf, size_t count)
{
	bool on;

	if (kstrtobool(buf, &on))
		return -EINVAL;
	mock_post(on ? FF_POLLEVT_SCREEN_ON : FF_POLLEVT_SCREEN_OFF);
	return count;
}
static DEVICE_ATTR_WO(screen);

static struct attribute *mock_attrs[] = {
	&dev_attr_touch.attr,
	&dev_attr_screen.attr,
	NULL,
};
ATTRIBUTE_GROUPS(mock);

static struct miscdevice mock_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "focaltech_fp",
	.fops = &mock_fops,
	.groups = mock_groups,
};

module_misc_device(mock_misc);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("/dev/focaltech_fp without hardware (qemu bench)");

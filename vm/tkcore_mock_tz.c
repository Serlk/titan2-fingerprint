// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * tkcore_mock_tz: a fake secure world behind the real tkcore core driver, for the
 * qemu VM (vm/run.sh). It takes the place of tkcore_drv (SMC/FF-A to
 * the TrustKernel TEE) and answers every session open and command with
 * TEEC_SUCCESS, so that the whole normal-world chain
 *   t2-fp -> bionic_translation -> fingerprint HAL -> libteec -> /dev/tkcore_client
 *   -> tkcore core (sessions, shared memory, dma-buf) -> backend
 * can be exercised on the PC. There is no fingerprint TA here: the HAL sees empty
 * answers and stops wherever it needs real data from the TA.
 *
 * Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/mm.h>

#include "linux/tee_kernel_api.h"
#include "linux/tee_tkcore.h"

static struct platform_device *mock_pdev;
static struct tee *mock_tee;
static atomic_t mock_sessid = ATOMIC_INIT(0x1000);
static atomic_t mock_invokes = ATOMIC_INIT(0);

static int mock_start(struct tee *tee)
{
	pr_info("tkcore_mock_tz: started (no secure world, every command succeeds)\n");
	return 0;
}

static int mock_stop(struct tee *tee)
{
	return 0;
}

static int mock_open(struct tee_session *sess, struct tee_cmd *cmd)
{
	const u8 *uuid = cmd->uuid ? cmd->uuid->static_shm.kaddr : NULL;

	sess->sessid = atomic_inc_return(&mock_sessid);
	if (uuid)
		pr_info("tkcore_mock_tz: open session %#x for TA %08x-%04x-%04x-%02x%02x%02x%02x%02x%02x%02x%02x\n",
			sess->sessid, *(const u32 *)uuid, *(const u16 *)(uuid + 4),
			*(const u16 *)(uuid + 6), uuid[8], uuid[9], uuid[10], uuid[11],
			uuid[12], uuid[13], uuid[14], uuid[15]);
	else
		pr_info("tkcore_mock_tz: open session %#x (no uuid)\n", sess->sessid);
	cmd->err = TEEC_SUCCESS;
	cmd->origin = TEEC_ORIGIN_TRUSTED_APP;
	return 0;
}

static int mock_invoke(struct tee_session *sess, struct tee_cmd *cmd)
{
	int i, n = atomic_inc_return(&mock_invokes);

	for (i = 0; i < TEEC_CONFIG_PAYLOAD_REF_COUNT; i++) {
		u32 t = TEEC_PARAM_TYPE_GET(cmd->param.type, i);
		struct tee_shm *shm = cmd->param.params[i].shm;

		switch (t) {
		case TEEC_VALUE_INPUT:
		case TEEC_VALUE_INOUT:
			pr_info("tkcore_mock_tz: [%d] sess %#x cmd %u p%d value in a=%#x b=%#x\n",
				n, sess->sessid, cmd->cmd, i, cmd->param.params[i].value.a,
				cmd->param.params[i].value.b);
			break;
		case TEEC_MEMREF_TEMP_INPUT:
		case TEEC_MEMREF_TEMP_INOUT:
		case TEEC_MEMREF_PARTIAL_INPUT:
		case TEEC_MEMREF_PARTIAL_INOUT:
		case TEEC_MEMREF_WHOLE:
			if (!IS_ERR_OR_NULL(shm))
				pr_info("tkcore_mock_tz: [%d] sess %#x cmd %u p%d memref %zu bytes: %*ph\n",
					n, sess->sessid, cmd->cmd, i, shm->size_req,
					(int)min_t(size_t, shm->size_req, 16), shm->static_shm.kaddr);
			break;
		default:
			break;
		}
		if (t == TEEC_VALUE_OUTPUT || t == TEEC_VALUE_INOUT) {
			cmd->param.params[i].value.a = 0;
			cmd->param.params[i].value.b = 0;
		}
	}
	cmd->err = TEEC_SUCCESS;
	cmd->origin = TEEC_ORIGIN_TRUSTED_APP;
	return 0;
}

static int mock_cancel(struct tee_session *sess, struct tee_cmd *cmd)
{
	cmd->err = TEEC_SUCCESS;
	cmd->origin = TEEC_ORIGIN_TRUSTED_APP;
	return 0;
}

static int mock_close(struct tee_session *sess)
{
	pr_info("tkcore_mock_tz: close session %#x\n", sess->sessid);
	return 0;
}

static struct tee_shm *mock_alloc(struct tee *tee, size_t size, uint32_t flags)
{
	struct tee_shm *shm;
	struct page *page;
	size_t len = PAGE_ALIGN(size ?: 1);
	int order = get_order(len);

	shm = devm_kzalloc(tee->dev, sizeof(*shm), GFP_KERNEL);
	if (!shm)
		return ERR_PTR(-ENOMEM);
	page = alloc_pages(GFP_KERNEL | __GFP_ZERO, order);
	if (!page) {
		devm_kfree(tee->dev, shm);
		return ERR_PTR(-ENOMEM);
	}
	if (sg_alloc_table(&shm->static_shm.sgt, 1, GFP_KERNEL)) {
		__free_pages(page, order);
		devm_kfree(tee->dev, shm);
		return ERR_PTR(-ENOMEM);
	}
	sg_set_page(shm->static_shm.sgt.sgl, page, PAGE_SIZE << order, 0);
	shm->static_shm.kaddr = page_address(page);
	shm->static_shm.paddr = page_to_phys(page);
	shm->size_req = size;
	shm->size_alloc = PAGE_SIZE << order;
	shm->flags = flags | TEE_SHM_CACHED;
	return shm;
}

static void mock_free(struct tee_shm *shm)
{
	struct page *page = sg_page(shm->static_shm.sgt.sgl);

	sg_free_table(&shm->static_shm.sgt);
	__free_pages(page, get_order(shm->size_alloc));
	devm_kfree(shm->tee->dev, shm);
}

static int mock_shm_inc_ref(struct tee_shm *shm)
{
	return 0;
}

static const struct tee_ops mock_ops = {
	.type = "mock",
	.owner = THIS_MODULE,
	.start = mock_start,
	.stop = mock_stop,
	.open = mock_open,
	.close = mock_close,
	.invoke = mock_invoke,
	.cancel = mock_cancel,
	.alloc = mock_alloc,
	.free = mock_free,
	.shm_inc_ref = mock_shm_inc_ref,
};

static int __init mock_init(void)
{
	int ret;

	mock_pdev = platform_device_register_simple("tkcore-mock", -1, NULL, 0);
	if (IS_ERR(mock_pdev))
		return PTR_ERR(mock_pdev);
	/* same device name as tkcore_drv so that libteec finds /dev/tkcore_client */
	mock_tee = tee_core_alloc(&mock_pdev->dev, "tkcoredrv", 0, &mock_ops, 0);
	if (!mock_tee) {
		ret = -ENOMEM;
		goto err_pdev;
	}
	/* tee_common_open() finds the tee through the parent device's drvdata */
	dev_set_drvdata(&mock_pdev->dev, mock_tee);
	ret = tee_core_add(mock_tee);
	if (ret)
		goto err_free;
	ret = __tee_get(mock_tee);
	if (ret)
		goto err_del;
	pr_info("tkcore_mock_tz: registered\n");
	return 0;
err_del:
	tee_core_del(mock_tee);
	mock_tee = NULL;
	goto err_pdev;
err_free:
	tee_core_free(mock_tee);
err_pdev:
	platform_device_unregister(mock_pdev);
	return ret;
}

static void __exit mock_exit(void)
{
	if (mock_tee)
		tee_core_del(mock_tee);
	platform_device_unregister(mock_pdev);
}

module_init(mock_init);
module_exit(mock_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("tkcore backend that fakes the TEE (qemu bench)");

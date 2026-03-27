#include "OSSLDevice.h"
#include <time.h>
#include "SDF.h"

using namespace cm;

int SDF_OpenDevice(void** phDeviceHandle)
{
	Device* hDevice = new OSSLDevice();
	if (hDevice == NULL) {
		return CMR_MALLOC;
	}
	*phDeviceHandle = hDevice;
	return SDR_OK;
}

int SDF_CloseDevice(void* hDeviceHandle)
{
	if (hDeviceHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	Device* hDevice = (Device*)hDeviceHandle;
	delete hDevice;
	return SDR_OK;
}

int SDF_OpenSession(void* hDeviceHandle,
	void** phSessionHandle)
{
	if (hDeviceHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	Device* hDevice = (Device*)hDeviceHandle;

	Session* hSession = hDevice->OpenSession();
	if (hSession == NULL) {
		return CMR_MALLOC;
	}
	*phSessionHandle = hSession;
	return SDR_OK;
}

int SDF_CloseSession(void* hSessionHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	Session* hSession = (Session*)hSessionHandle;
	hSession->GetDevice()->CloseSession(hSession);
	return SDR_OK;
}

int SDF_GetDeviceInfo(void* hSessionHandle,
	DEVICEINFO* pstDeviceInfo)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pstDeviceInfo == NULL) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->GetDeviceInfo(hSession, pstDeviceInfo);
	if (rt != SDR_OK) {
		return rt;
	}
	return rt;
}

int SDF_GenerateRandom(void* hSessionHandle,
	unsigned int uiLength,
	unsigned char* pucRandom)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiLength == 0) {
		return SDR_OK;
	}
	if (pucRandom == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->GenerateRandom(hSession, uiLength, pucRandom);
	if (rt != SDR_OK) {
		return rt;
	}
	return rt;
}

int SDF_GetPrivateKeyAccessRight(void* hSessionHandle,
	unsigned int uiKeyIndex,
	unsigned char* pucPassword, unsigned int uiPwdLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucPassword == NULL && uiPwdLength != 0) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (hSession->IsIndexAccessed(uiKeyIndex)) {
		return SDR_OK;
	}
	rt = hSession->GetDevice()->GetPrivateKeyAccessRight(hSession, uiKeyIndex, pucPassword, uiPwdLength);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddIndexAccessed(uiKeyIndex);
	return SDR_OK;
}

int SDF_ReleasePrivateKeyAccessRight(void* hSessionHandle,
	unsigned int uiKeyIndex)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiKeyIndex)) {
		return SDR_OK;
	}

	rt = hSession->GetDevice()->ReleasePrivateKeyAccessRight(hSession, uiKeyIndex);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->DeleteIndexAccessed(uiKeyIndex);
	return SDR_OK;
}

int SDF_ExportSignPublicKey_RSA(void* hSessionHandle,
	unsigned int uiKeyIndex,
	RSArefPublicKey* pucPublicKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExportSignPublicKey_RSA(hSession, uiKeyIndex, pucPublicKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExportEncPublicKey_RSA(void* hSessionHandle,
	unsigned int uiKeyIndex,
	RSArefPublicKey* pucPublicKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExportEncPublicKey_RSA(hSession, uiKeyIndex, pucPublicKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_GenerateKeyPair_RSA(void* hSessionHandle,
	unsigned int uiKeyBits,
	RSArefPublicKey* pucPublicKey, RSArefPrivateKey* pucPrivateKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyBits < 512 || uiKeyBits > RSAref_MAX_BITS) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL || pucPrivateKey == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->GenerateKeyPair_RSA(hSession, uiKeyBits, pucPublicKey, pucPrivateKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_GenerateKeyWithIPK_RSA(void* hSessionHandle,
	unsigned int uiIPKIndex,
	unsigned int uiKeyBits,
	unsigned char* pucKey, unsigned int* puiKeyLength,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiIPKIndex == 0) {
		return SDR_INARGERR;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || puiKeyLength == NULL || phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->GenerateKeyWithIPK_RSA(hSession, uiIPKIndex, uiKeyBits, pucKey, puiKeyLength, &hKey);
	if (rt != SDR_OK) {
        hSession->DeleteSessionKey(hKey);
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_GenerateKeyWithEPK_RSA(void* hSessionHandle,
	unsigned int uiKeyBits,
	RSArefPublicKey* pucPublicKey,
	unsigned char* pucKey, unsigned int* puiKeyLength,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || puiKeyLength == NULL || phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->GenerateKeyWithEPK_RSA(hSession, uiKeyBits, pucPublicKey, pucKey, puiKeyLength, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_ImportKeyWithISK_RSA(void* hSessionHandle,
	unsigned int uiISKIndex,
	unsigned char* pucKey, unsigned int uiKeyLength,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || uiKeyLength == 0) {
		return SDR_INARGERR;
	}
	if (phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiISKIndex)) {
		return SDR_PARDENY;
	}
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->ImportKeyWithISK_RSA(hSession, uiISKIndex, pucKey, uiKeyLength, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_ExchangeDigitEnvelopeBaseOnRSA(void* hSessionHandle,
	unsigned int uiKeyIndex,
	RSArefPublicKey* pucPublicKey,
	unsigned char* pucDEInput, unsigned int uiDELength,
	unsigned char* pucDEOuput, unsigned int* puiDELength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucDEInput == NULL || uiDELength == 0) {
		return SDR_INARGERR;
	}
	if (pucDEOuput == NULL || puiDELength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiKeyIndex)) {
		return SDR_PARDENY;
	}
	rt = hSession->GetDevice()->ExchangeDigitEnvelopeBaseOnRSA(hSession,
		uiKeyIndex, pucPublicKey, pucDEInput, uiDELength, pucDEOuput, puiDELength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExportSignPublicKey_ECC(void* hSessionHandle,
	unsigned int uiKeyIndex,
	ECCrefPublicKey* pucPublicKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExportSignPublicKey_ECC(hSession, uiKeyIndex, pucPublicKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExportEncPublicKey_ECC(void* hSessionHandle,
	unsigned int uiKeyIndex,
	ECCrefPublicKey* pucPublicKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExportEncPublicKey_ECC(hSession, uiKeyIndex, pucPublicKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_GenerateKeyPair_ECC(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned int uiKeyBits,
	ECCrefPublicKey* pucPublicKey, ECCrefPrivateKey* pucPrivateKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (uiKeyBits != 256) {
		return SDR_INARGERR;
	}
	if (pucPublicKey == NULL || pucPrivateKey == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->GenerateKeyPair_ECC(hSession, uiAlgID, uiKeyBits, pucPublicKey, pucPrivateKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_GenerateKeyWithIPK_ECC(void* hSessionHandle,
	unsigned int uiIPKIndex,
	unsigned int uiKeyBits,
	ECCCipher* pucKey,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiIPKIndex == 0) {
		return SDR_INARGERR;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->GenerateKeyWithIPK_ECC(hSession, uiIPKIndex, uiKeyBits, pucKey, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_GenerateKeyWithEPK_ECC(void* hSessionHandle,
	unsigned int uiKeyBits,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	ECCCipher* pucKey,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->GenerateKeyWithEPK_ECC(hSession, uiKeyBits, uiAlgID, pucPublicKey, pucKey, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_ImportKeyWithISK_ECC(void* hSessionHandle,
	unsigned int uiISKIndex,
	ECCCipher* pucKey,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL) {
		return SDR_INARGERR;
	}
	if (phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiISKIndex)) {
		return SDR_PARDENY;
	}
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->ImportKeyWithISK_ECC(hSession, uiISKIndex, pucKey, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_GenerateAgreementDataWithECC(void* hSessionHandle,
	unsigned int uiISKIndex,
	unsigned int uiKeyBits,
	unsigned char* pucSponsorID, unsigned int uiSponsorIDLength,
	ECCrefPublicKey* pucSponsorPublicKey, ECCrefPublicKey* pucSponsorTmpPublicKey,
	void** phAgreementHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (uiSponsorIDLength != 0 && pucSponsorID == NULL) {
		return SDR_INARGERR;
	}
	if (pucSponsorPublicKey == NULL || pucSponsorTmpPublicKey == NULL || phAgreementHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiISKIndex)) {
		return SDR_PARDENY;
	}
	rt = hSession->GetDevice()->ExportEncPublicKey_ECC(hSession, uiISKIndex, pucSponsorPublicKey);
	if (rt != SDR_OK) {
		return rt;
	}
	ECCrefPrivateKey tmpPriKey = { 0 };
	rt = hSession->GetDevice()->GenerateKeyPair_ECC(hSession, SGD_SM2, 256, pucSponsorTmpPublicKey, &tmpPriKey);
	if (rt != SDR_OK) {
		return rt;
	}
	Agreement* hAgree = hSession->NewAgreement();
	if (hAgree == NULL) {
		return CMR_MALLOC;
	}
	hAgree->Set(uiKeyBits, pucSponsorID, uiSponsorIDLength, uiISKIndex, pucSponsorPublicKey, pucSponsorTmpPublicKey, &tmpPriKey);
	*phAgreementHandle = hAgree;
	return SDR_OK;
}

int SDF_GenerateKeyWithECC(void* hSessionHandle,
	unsigned char* pucResponseID, unsigned int uiResponseIDLength,
	ECCrefPublicKey* pucResponsePublicKey, ECCrefPublicKey* pucResponseTmpPublicKey,
	void* hAgreementHandle,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucResponseID == NULL && uiResponseIDLength == 0) {
		return SDR_INARGERR;
	}
	if (pucResponsePublicKey == NULL || pucResponseTmpPublicKey == NULL || hAgreementHandle == NULL) {
		return SDR_INARGERR;
	}
	if (phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	Agreement* hAgree = (Agreement*)hAgreementHandle;
	if (!hSession->IsAgreementValid(hAgree)) {
		return CMR_HANDLE_INVALID;
	}
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->ECCKeyAgree(hSession, true,
		(unsigned char*)hAgree->sponsorId.data(), hAgree->sponsorId.size(),
		hAgree->sponsorPriIndex, &hAgree->sponsorTmpPubKey, &hAgree->sponsorTmpPriKey,
		pucResponseID, uiResponseIDLength, pucResponsePublicKey, pucResponseTmpPublicKey,
		hAgree->keyBits,
		&hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	hSession->DeleteAgreement(hAgree);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_GenerateAgreementDataAndKeyWithECC(void* hSessionHandle,
	unsigned int uiISKIndex,
	unsigned int uiKeyBits,
	unsigned char* pucResponseID, unsigned int uiResponseIDLength,
	unsigned char* pucSponsorID, unsigned int uiSponsorIDLength,
	ECCrefPublicKey* pucSponsorPublicKey, ECCrefPublicKey* pucSponsorTmpPublicKey,
	ECCrefPublicKey* pucResponsePublicKey, ECCrefPublicKey* pucResponseTmpPublicKey,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (uiResponseIDLength != 0 && pucResponseID == NULL) {
		return SDR_INARGERR;
	}
	if (uiSponsorIDLength != 0 && pucSponsorID == NULL) {
		return SDR_INARGERR;
	}
	if (pucSponsorPublicKey == NULL || pucSponsorTmpPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucResponsePublicKey == NULL || pucResponseTmpPublicKey == NULL || phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiISKIndex)) {
		return SDR_PARDENY;
	}
	rt = hSession->GetDevice()->ExportEncPublicKey_ECC(hSession, uiISKIndex, pucResponsePublicKey);
	if (rt != SDR_OK) {
		return rt;
	}
	ECCrefPrivateKey tmpPriKey = { 0 };
	rt = hSession->GetDevice()->GenerateKeyPair_ECC(hSession, SGD_SM2, 256, pucResponseTmpPublicKey, &tmpPriKey);
	if (rt != SDR_OK) {
		return rt;
	}
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->ECCKeyAgree(hSession, false,
		pucResponseID, uiResponseIDLength, uiISKIndex, pucResponseTmpPublicKey, &tmpPriKey,
		pucSponsorID, uiSponsorIDLength, pucSponsorPublicKey, pucSponsorTmpPublicKey,
		uiKeyBits,
		&hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_ExchangeDigitEnvelopeBaseOnECC(
	void* hSessionHandle,
	unsigned int uiKeyIndex,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	ECCCipher* pucEncDataIn,
	ECCCipher* pucEncDataOut)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucEncDataIn == NULL) {
		return SDR_INARGERR;
	}
	if (pucEncDataOut == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiKeyIndex)) {
		return SDR_PARDENY;
	}
	rt = hSession->GetDevice()->ExchangeDigitEnvelopeBaseOnECC(hSession,
		uiKeyIndex, uiAlgID, pucPublicKey, pucEncDataIn, pucEncDataOut);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_GenerateKeyWithKEK(void* hSessionHandle,
	unsigned int uiKeyBits,
	unsigned int uiAlgID,
	unsigned int uiKEKIndex,
	unsigned char* pucKey, unsigned int* puiKeyLength,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyBits != SM4_KEY_BITS) {
		return SDR_INARGERR;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		return SDR_INARGERR;
	}
	if (uiKEKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || puiKeyLength == NULL || phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->GenerateKeyWithKEK(hSession, uiKeyBits, uiAlgID, uiKEKIndex, pucKey, puiKeyLength, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_ImportKeyWithKEK(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned int uiKEKIndex,
	unsigned char* pucKey, unsigned int uiKeyLength,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		return SDR_INARGERR;
	}
	if (uiKEKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucKey == NULL || uiKeyLength != SM4_KEY_SIZE) {
		return SDR_INARGERR;
	}
	if (phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->ImportKeyWithKEK(hSession, uiAlgID, uiKEKIndex, pucKey, uiKeyLength, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_DestroyKey(void* hSessionHandle,
	void* hKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return SDR_INARGERR;
	}
	//int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	hSession->DeleteSessionKey(hKey);
	return SDR_OK;
}

int SDF_ExternalPublicKeyOperation_RSA(void* hSessionHandle,
	RSArefPublicKey* pucPublicKey,
	unsigned char* pucDataInput, unsigned int uiInputLength,
	unsigned char* pucDataOutput, unsigned int* puiOutputLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucDataInput == NULL || uiInputLength == 0) {
		return SDR_INARGERR;
	}
	if (pucDataOutput == NULL || puiOutputLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalPublicKeyOperation_RSA(hSession,
		pucPublicKey, pucDataInput, uiInputLength, pucDataOutput, puiOutputLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalPrivateKeyOperation_RSA(void* hSessionHandle,
	RSArefPrivateKey* pucPrivateKey,
	unsigned char* pucDataInput, unsigned int uiInputLength,
	unsigned char* pucDataOutput, unsigned int* puiOutputLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucPrivateKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucDataInput == NULL || uiInputLength == 0) {
		return SDR_INARGERR;
	}
	if (pucDataOutput == NULL || puiOutputLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalPrivateKeyOperation_RSA(hSession,
		pucPrivateKey, pucDataInput, uiInputLength, pucDataOutput, puiOutputLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_InternalPublicKeyOperation_RSA(void* hSessionHandle,
	unsigned int uiKeyIndex,
	unsigned char* pucDataInput, unsigned int uiInputLength,
	unsigned char* pucDataOutput, unsigned int* puiOutputLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucDataInput == NULL || uiInputLength == 0) {
		return SDR_INARGERR;
	}
	if (pucDataOutput == NULL || puiOutputLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->InternalPublicKeyOperation_RSA(hSession,
		uiKeyIndex, pucDataInput, uiInputLength, pucDataOutput, puiOutputLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_InternalPrivateKeyOperation_RSA(void* hSessionHandle,
	unsigned int uiKeyIndex,
	unsigned char* pucDataInput, unsigned int uiInputLength,
	unsigned char* pucDataOutput, unsigned int* puiOutputLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiKeyIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucDataInput == NULL || uiInputLength == 0) {
		return SDR_INARGERR;
	}
	if (pucDataOutput == NULL || puiOutputLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiKeyIndex)) {
		return SDR_PARDENY;
	}
	rt = hSession->GetDevice()->InternalPrivateKeyOperation_RSA(hSession,
		uiKeyIndex, pucDataInput, uiInputLength, pucDataOutput, puiOutputLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalSign_ECC(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPrivateKey* pucPrivateKey,
	unsigned char* pucData, unsigned int uiDataLength,
	ECCSignature* pucSignature)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (pucPrivateKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucSignature == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalSign_ECC(hSession,
		uiAlgID, pucPrivateKey, pucData, uiDataLength, pucSignature);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalVerify_ECC(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	unsigned char* pucData, unsigned int uiDataLength,
	ECCSignature* pucSignature)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucSignature == NULL) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalVerify_ECC(hSession,
		uiAlgID, pucPublicKey, pucData, uiDataLength, pucSignature);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_InternalSign_ECC(void* hSessionHandle,
	unsigned int uiISKIndex,
	unsigned char* pucData, unsigned int uiDataLength,
	ECCSignature* pucSignature)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucSignature == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	if (!hSession->IsIndexAccessed(uiISKIndex)) {
		return SDR_PARDENY;
	}
	rt = hSession->GetDevice()->InternalSign_ECC(hSession, uiISKIndex, pucData, uiDataLength, pucSignature);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_InternalVerify_ECC(void* hSessionHandle,
	unsigned int uiIPKIndex,
	unsigned char* pucData, unsigned int uiDataLength,
	ECCSignature* pucSignature)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiIPKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucSignature == NULL) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->InternalVerify_ECC(hSession, uiIPKIndex, pucData, uiDataLength, pucSignature);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalEncrypt_ECC(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	unsigned char* pucData, unsigned int uiDataLength,
	ECCCipher* pucEncData)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL) {
		return SDR_OUTARGERR;
	}
	if (uiDataLength > sizeof(pucEncData->C)) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalEncrypt_ECC(hSession,
		uiAlgID, pucPublicKey, pucData, uiDataLength, pucEncData);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalDecrypt_ECC(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPrivateKey* pucPrivateKey,
	ECCCipher* pucEncData,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 && uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM2_3) {
		return SDR_ALGNOTSUPPORT;
	}
	if (pucPrivateKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalDecrypt_ECC(hSession,
		uiAlgID, pucPrivateKey, pucEncData, pucData, puiDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_InternalEncrypt_ECC(void* hSessionHandle,
	unsigned int uiIPKIndex,
	unsigned char* pucData, unsigned int uiDataLength,
	ECCCipher* pucEncData)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiIPKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL) {
		return SDR_OUTARGERR;
	}
	if (uiDataLength > sizeof(pucEncData->C)) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->InternalEncrypt_ECC(hSession, uiIPKIndex, pucData, uiDataLength, pucEncData);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_InternalDecrypt_ECC(void* hSessionHandle,
	unsigned int uiISKIndex,
	ECCCipher* pucEncData,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->InternalDecrypt_ECC(hSession, uiISKIndex, pucEncData, pucData, puiDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_Encrypt(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucIV,
	unsigned char* pucData, unsigned int uiDataLength,
	unsigned char* pucEncData, unsigned int* puiEncDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL) {
			return SDR_INARGERR;
		}
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL || puiEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	rt = hSession->GetDevice()->Encrypt(hSession, hKey,
		uiAlgID, pucIV, pucData, uiDataLength, pucEncData, puiEncDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_Decrypt(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucIV,
	unsigned char* pucEncData, unsigned int uiEncDataLength,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL) {
			return SDR_INARGERR;
		}
	}
	if (pucEncData == NULL || uiEncDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	rt = hSession->GetDevice()->Decrypt(hSession, hKey,
		uiAlgID, pucIV, pucEncData, uiEncDataLength, pucData, puiDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_CalculateMAC(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucIV,
	unsigned char* pucData, unsigned int uiDataLength,
	unsigned char* pucMAC, unsigned int* puiMACLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_MAC) {
		return SDR_ALGMODNOTSUPPORT;
	}
	uiAlgID = SGD_SM4_CBC;
	if (pucIV == NULL) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucMAC == NULL || puiMACLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	rt = hSession->GetDevice()->CalculateMAC(hSession, hKey,
		uiAlgID, pucIV, pucData, uiDataLength, pucMAC, puiMACLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalKeyEncrypt(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned char* pucKey, unsigned int uiKeyLength,
	unsigned char* pucIV, unsigned int uiIVLength,
	unsigned char* pucData, unsigned int uiDataLength,
	unsigned char* pucEncData, unsigned int* puiEncDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucKey == NULL || uiKeyLength != SM4_KEY_SIZE) {
		return SDR_KEYERR;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL || puiEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalKeyEncrypt(hSession, uiAlgID, pucKey, uiKeyLength,
		pucIV, uiIVLength, pucData, uiDataLength, pucEncData, puiEncDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ExternalKeyDecrypt(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned char* pucKey, unsigned int uiKeyLength,
	unsigned char* pucIV, unsigned int uiIVLength,
	unsigned char* pucEncData, unsigned int uiEncDataLength,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucKey == NULL || uiKeyLength != SM4_KEY_SIZE) {
		return SDR_KEYERR;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	if (pucEncData == NULL || uiEncDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ExternalKeyDecrypt(hSession, uiAlgID, pucKey, uiKeyLength,
		pucIV, uiIVLength, pucEncData, uiEncDataLength, pucData, puiDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_EncryptInit(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucIV, unsigned int uiIVLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	void* hCtx = NULL;
	rt = hSession->GetDevice()->EncryptInit(hSession, hKey, uiAlgID, pucIV, uiIVLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetEncryptContext(hCtx, hSession->GetDevice()->GetFnFreeContext_Encrypt());
	return SDR_OK;
}

int SDF_ExternalKeyEncryptInit(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned char* pucKey, unsigned int uiKeyLength,
	unsigned char* pucIV, unsigned int uiIVLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucKey == NULL || uiKeyLength != SM4_KEY_SIZE) {
		return SDR_KEYERR;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = NULL;
	rt = hSession->GetDevice()->ExternalKeyEncryptInit(hSession, uiAlgID, pucKey, uiKeyLength, pucIV, uiIVLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetEncryptContext(hCtx, hSession->GetDevice()->GetFnFreeContext_Encrypt());
	return SDR_OK;
}

int SDF_EncryptUpdate(void* hSessionHandle,
	unsigned char* pucData, unsigned int uiDataLength,
	unsigned char* pucEncData, unsigned int* puiEncDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL || puiEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetEncryptContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->EncryptUpdate(hSession, hCtx,
		pucData, uiDataLength, pucEncData, puiEncDataLength);
	if (rt != SDR_OK) {
		hSession->ClearEncryptContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_EncryptFinal(void* hSessionHandle,
	unsigned char* pucLastEncData, unsigned int* puiLastEncDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucLastEncData == NULL || puiLastEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetEncryptContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	unsigned char buf[SM4_BLOCK_SIZE] = { 0 };
	unsigned int len = sizeof(buf);
	rt = hSession->GetDevice()->EncryptFinal(hSession, hCtx,
		buf, &len);
	hSession->ClearEncryptContext();
	if (rt != SDR_OK) {
		return rt;
	}
	if (len > 0 && pucLastEncData != NULL) {
		memcpy(pucLastEncData, buf, len);
	}
	*puiLastEncDataLength = len;
	return SDR_OK;
}

int SDF_DecryptInit(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucIV, unsigned int uiIVLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	void* hCtx = NULL;
	rt = hSession->GetDevice()->DecryptInit(hSession, hKey, uiAlgID, pucIV, uiIVLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetDecryptContext(hCtx, hSession->GetDevice()->GetFnFreeContext_Decrypt());
	return SDR_OK;
}

int SDF_ExternalKeyDecryptInit(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned char* pucKey, unsigned int uiKeyLength,
	unsigned char* pucIV, unsigned int uiIVLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucKey == NULL || uiKeyLength != SM4_KEY_SIZE) {
		return SDR_KEYERR;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB && uiAlgID != SGD_SM4_CBC && uiAlgID != SGD_SM4_CFB && uiAlgID != SGD_SM4_OFB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_ECB) {
		if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = NULL;
	rt = hSession->GetDevice()->ExternalKeyDecryptInit(hSession, uiAlgID, pucKey, uiKeyLength, pucIV, uiIVLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetDecryptContext(hCtx, hSession->GetDevice()->GetFnFreeContext_Decrypt());
	return SDR_OK;
}

int SDF_DecryptUpdate(void* hSessionHandle,
	unsigned char* pucEncData, unsigned int uiEncDataLength,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucEncData == NULL || uiEncDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetDecryptContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->DecryptUpdate(hSession, hCtx,
		pucEncData, uiEncDataLength, pucData, puiDataLength);
	if (rt != SDR_OK) {
		hSession->ClearDecryptContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_DecryptFinal(void* hSessionHandle,
	unsigned char* pucLastData, unsigned int* puiLastDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucLastData == NULL || puiLastDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetDecryptContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	unsigned char buf[SM4_BLOCK_SIZE] = { 0 };
	unsigned int len = sizeof(buf);
	rt = hSession->GetDevice()->DecryptFinal(hSession, hCtx,
		buf, &len);
	hSession->ClearDecryptContext();
	if (rt != SDR_OK) {
		return rt;
	}
	if (len > 0 && pucLastData != NULL) {
		memcpy(pucLastData, buf, len);
	}
	*puiLastDataLength = len;
	return SDR_OK;
}

int SDF_CalculateMACInit(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucIV, unsigned int uiIVLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_MAC) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucIV == NULL || uiIVLength != SM4_BLOCK_SIZE) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	void* hCtx = NULL;
	rt = hSession->GetDevice()->CalculateMACInit(hSession, hKey, uiAlgID, pucIV, uiIVLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetMACContext(hCtx, hSession->GetDevice()->GetFnFreeContext_MAC());
	return SDR_OK;
}

int SDF_CalculateMACUpdate(void* hSessionHandle,
	unsigned char* pucData, unsigned int uiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetMACContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->CalculateMACUpdate(hSession, hCtx,
		pucData, uiDataLength);
	if (rt != SDR_OK) {
		hSession->ClearMACContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_CalculateMACFinal(void* hSessionHandle,
	unsigned char* pucMac, unsigned int* puiMacLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucMac == NULL || puiMacLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetMACContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	unsigned char buf[SM4_BLOCK_SIZE] = { 0 };
	unsigned int len = sizeof(buf);
	rt = hSession->GetDevice()->CalculateMACFinal(hSession, hCtx,
		buf, &len);
	hSession->ClearMACContext();
	if (rt != SDR_OK) {
		return rt;
	}
	if (len > 0 && pucMac != NULL) {
		memcpy(pucMac, buf, len);
	}
	*puiMacLength = len;
	return SDR_OK;
}

int SDF_AuthEnc(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucStartVar, unsigned int uiStartVarLength,
	unsigned char* pucAad, unsigned int uiAadLength,
	unsigned char* pucData, unsigned int uiDataLength,
	unsigned char* pucEncData, unsigned int* puiEncDataLength,
	unsigned char* pucAuthData, unsigned int* puiAuthDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_CCM && uiAlgID != SGD_SM4_GCM) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucStartVar == NULL || uiStartVarLength == 0) {
		return SDR_INARGERR;
	}
	if (pucAad == NULL && uiAadLength != 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL || puiEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	if (pucAuthData == NULL || puiAuthDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	if (uiAlgID == SGD_SM4_CCM) {
		*puiAuthDataLength = SM4_BLOCK_SIZE;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	rt = hSession->GetDevice()->AuthEnc(hSession, hKey,
		uiAlgID, pucStartVar, uiStartVarLength, pucAad, uiAadLength,
		pucData, uiDataLength, pucEncData, puiEncDataLength, pucAuthData, puiAuthDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_AuthDec(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucStartVar, unsigned int uiStartVarLength,
	unsigned char* pucAad, unsigned int uiAadLength,
	unsigned char* pucAuthData, unsigned int* puiAuthDataLength,
	unsigned char* pucEncData, unsigned int uiEncDataLength,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_CCM && uiAlgID != SGD_SM4_GCM) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucStartVar == NULL || uiStartVarLength == 0) {
		return SDR_INARGERR;
	}
	if (pucAad == NULL && uiAadLength != 0) {
		return SDR_INARGERR;
	}
	if (pucAuthData == NULL || puiAuthDataLength == NULL || *puiAuthDataLength == 0) {
		return SDR_INARGERR;
	}
	if (uiAlgID == SGD_SM4_GCM) {
		if (*puiAuthDataLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	if (pucEncData == NULL || uiEncDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}

	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	rt = hSession->GetDevice()->AuthDec(hSession, hKey,
		uiAlgID, pucStartVar, uiStartVarLength, pucAad, uiAadLength,
		pucAuthData, *puiAuthDataLength, pucEncData, uiEncDataLength, pucData, puiDataLength);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_AuthEncInit(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucStartVar, unsigned int uiStartVarLength,
	unsigned char* pucAad, unsigned int uiAadLength,
	unsigned int uiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_CCM && uiAlgID != SGD_SM4_GCM) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucStartVar == NULL || uiStartVarLength == 0) {
		return SDR_INARGERR;
	}
	if (pucAad == NULL && uiAadLength != 0) {
		return SDR_INARGERR;
	}
	if (uiAlgID == SGD_SM4_CCM) {
		if (uiDataLength == 0) {
			return SDR_INARGERR;
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	void* hCtx = NULL;
	rt = hSession->GetDevice()->AuthEncInit(hSession, hKey,
		uiAlgID, pucStartVar, uiStartVarLength, pucAad, uiAadLength, uiDataLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetAuthEncContext(hCtx, hSession->GetDevice()->GetFnFreeContext_AuthEnc());
	return SDR_OK;
}

int SDF_AuthEncUpdate(void* hSessionHandle,
	unsigned char* pucData, unsigned int uiDataLength,
	unsigned char* pucEncData, unsigned int* puiEncDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucEncData == NULL || puiEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetAuthEncContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->AuthEncUpdate(hSession, hCtx,
		pucData, uiDataLength, pucEncData, puiEncDataLength);
	if (rt != SDR_OK) {
		hSession->ClearAuthEncContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_AuthEncFinal(void* hSessionHandle,
	unsigned char* pucLastEncData, unsigned int* puiLastEncDataLength,
	unsigned char* pucAuthData, unsigned int* puiAuthDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (puiLastEncDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	if (pucAuthData == NULL || puiAuthDataLength == NULL) {
		return SDR_OUTARGERR;
	}

	if (pucLastEncData == NULL) {
		*puiLastEncDataLength = 0;
        return SDR_OK;
	}

	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetAuthEncContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->AuthEncFinal(hSession, hCtx,
		pucLastEncData, puiLastEncDataLength, pucAuthData, puiAuthDataLength);
	hSession->ClearAuthEncContext();
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_AuthDecInit(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID,
	unsigned char* pucStartVar, unsigned int uiStartVarLength,
	unsigned char* pucAad, unsigned int uiAadLength,
	unsigned char* pucAuthData, unsigned int uiAuthDataLength,
	unsigned int uiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if ((uiAlgID & 0x0000FF00) != (SGD_SM4_ECB & 0x0000FF00)) {//只支持SM4算法
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID != SGD_SM4_CCM && uiAlgID != SGD_SM4_GCM) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucStartVar == NULL || uiStartVarLength == 0) {
		return SDR_INARGERR;
	}
	if (pucAad == NULL && uiAadLength != 0) {
		return SDR_INARGERR;
	}
	if (pucAuthData == NULL || uiAuthDataLength == 0) {
		return SDR_INARGERR;
	}
	if (uiAlgID == SGD_SM4_CCM) {
		if (uiDataLength == 0) {
			return SDR_INARGERR;
		}
	}
	if (uiAlgID == SGD_SM4_GCM) {
		if (uiAuthDataLength != SM4_BLOCK_SIZE) {
			return SDR_INARGERR;
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	void* hCtx = NULL;
	rt = hSession->GetDevice()->AuthDecInit(hSession, hKey,
		uiAlgID, pucStartVar, uiStartVarLength, pucAad, uiAadLength, 
		pucAuthData, uiAuthDataLength, uiDataLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetAuthDecContext(hCtx, hSession->GetDevice()->GetFnFreeContext_AuthDec());
	return SDR_OK;
}

int SDF_AuthDecUpdate(void* hSessionHandle,
	unsigned char* pucEncData, unsigned int uiEncDataLength,
	unsigned char* pucData, unsigned int* puiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucEncData == NULL || uiEncDataLength == 0) {
		return SDR_INARGERR;
	}
	if (pucData == NULL || puiDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetAuthDecContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->AuthDecUpdate(hSession, hCtx, 
		pucEncData, uiEncDataLength, pucData, puiDataLength);
	if (rt != SDR_OK) {
		hSession->ClearAuthDecContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_AuthDecFinal(void* hSessionHandle,
	unsigned char* pucLastData, unsigned int* puiLastDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (puiLastDataLength == NULL) {
		return SDR_OUTARGERR;
	}
	if (pucLastData == NULL) {
		*puiLastDataLength = 0;
		return SDR_OK;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetAuthDecContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->AuthDecFinal(hSession, hCtx, pucLastData, puiLastDataLength);
	hSession->ClearAuthDecContext();
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_HMACInit(void* hSessionHandle,
	void* hKeyHandle,
	unsigned int uiAlgID)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (hKeyHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	//习惯上hmac根据哈希算法确定，此处同时支持哈希算法标识和hmac算法标识
	if (uiAlgID != SGD_SM3 && uiAlgID != SGD_SHA1 && uiAlgID != SGD_SHA256 &&
		uiAlgID != SGD_SM3_HMAC && uiAlgID != SGD_SHA256_HMAC) {
		return SDR_ALGMODNOTSUPPORT;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = (SessionKey*)hKeyHandle;
	if (!hSession->IsSessionKeyValid(hKey)) {
		return CMR_HANDLE_INVALID;
	}
	void* hCtx = NULL;
	rt = hSession->GetDevice()->HMACInit(hSession, hKey, uiAlgID, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetHMACContext(hCtx, hSession->GetDevice()->GetFnFreeContext_HMAC());
	return SDR_OK;
}

int SDF_ExternalKeyHMACInit(void* hSessionHandle,
	unsigned int uiAlgID,
	unsigned char* pucKey, unsigned int uiKeyLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucKey == NULL || uiKeyLength == 0) {
		return CMR_HANDLE_INVALID;
	}
	//习惯上hmac根据哈希算法确定，此处同时支持哈希算法标识和hmac算法标识
	if (uiAlgID != SGD_SM3 && uiAlgID != SGD_SHA1 && uiAlgID != SGD_SHA256 &&
		uiAlgID != SGD_SM3_HMAC && uiAlgID != SGD_SHA256_HMAC) {
		return SDR_ALGMODNOTSUPPORT;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = NULL;
	rt = hSession->GetDevice()->ExternalKeyHMACInit(hSession, uiAlgID, pucKey, uiKeyLength, &hCtx);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetHMACContext(hCtx, hSession->GetDevice()->GetFnFreeContext_HMAC());
	return SDR_OK;
}

int SDF_HMACUpdate(void* hSessionHandle,
	unsigned char* pucData, unsigned int uiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetHMACContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->HMACUpdate(hSession, hCtx, pucData, uiDataLength);
	if (rt != SDR_OK) {
		hSession->ClearHMACContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_HMACFinal(void* hSessionHandle,
	unsigned char* pucHMac, unsigned int* puiHMacLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucHMac == NULL || puiHMacLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hCtx = hSession->GetHMACContext();
	if (hCtx == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->HMACFinal(hSession, hCtx, pucHMac, puiHMacLength);
	hSession->ClearHMACContext();
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_HashInit(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	unsigned char* pucID, unsigned int uiIDLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM3 && uiAlgID != SGD_SHA1 && uiAlgID != SGD_SHA256) {
		return SDR_ALGNOTSUPPORT;
	}
	if (uiAlgID == SGD_SM3) {
		if (pucPublicKey != NULL) {
			if (pucID == NULL && uiIDLength != 0) {
				return SDR_INARGERR;
			}
		}
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hContext = NULL;
	rt = hSession->GetDevice()->HashInit(hSession, uiAlgID, pucPublicKey, pucID, uiIDLength, &hContext);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->SetHashContext(hContext, hSession->GetDevice()->GetFnFreeContext_Hash());
	return SDR_OK;
}

int SDF_HashUpdate(void* hSessionHandle,
	unsigned char* pucData, unsigned int uiDataLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucData == NULL || uiDataLength == 0) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hContext = hSession->GetHashContext();
	if (hContext == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->HashUpdate(hSession, hContext, pucData, uiDataLength);
	if (rt != SDR_OK) {
		hSession->ClearHashContext();
		return rt;
	}
	return SDR_OK;
}

int SDF_HashFinal(void* hSessionHandle,
	unsigned char* pucHash, unsigned int* puiHashLength)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucHash == NULL || puiHashLength == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	void* hContext = hSession->GetHashContext();
	if (hContext == NULL) {
		return SDR_STEPERR;
	}
	rt = hSession->GetDevice()->HashFinal(hSession, hContext, pucHash, puiHashLength);
	hSession->ClearHashContext();
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_CreateFile(void* hSessionHandle,
	unsigned char* pucFileName, unsigned int uiNameLen,
	unsigned int uiFileSize)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucFileName == NULL || uiNameLen == 0) {
		return SDR_INARGERR;
	}
	if (uiFileSize == 0) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->CreateFile(hSession, pucFileName, uiNameLen, uiFileSize);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ReadFile(void* hSessionHandle,
	unsigned char* pucFileName, unsigned int uiNameLen,
	unsigned int uiOffset,
	unsigned int* puiFileLength,
	unsigned char* pucBuffer)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucFileName == NULL || uiNameLen == NULL) {
		return SDR_INARGERR;
	}
	if (puiFileLength == NULL) {
		return SDR_INARGERR;
	}
	if (*puiFileLength == 0) {
		return SDR_OK;
	}
	if (pucBuffer == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ReadFile(hSession, pucFileName, uiNameLen, uiOffset, puiFileLength, pucBuffer);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_WriteFile(void* hSessionHandle,
	unsigned char* pucFileName, unsigned int uiNameLen,
	unsigned int uiOffset,
	unsigned int uiFileLength,
	unsigned char* pucBuffer)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucFileName == NULL || uiNameLen == NULL) {
		return SDR_INARGERR;
	}
	if (uiFileLength == 0) {
		return SDR_OK;
	}
	if (pucBuffer == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->WriteFile(hSession, pucFileName, uiNameLen, uiOffset, uiFileLength, pucBuffer);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_DeleteFile(void* hSessionHandle,
	unsigned char* pucFileName, unsigned int uiNameLen)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucFileName == NULL || uiNameLen == NULL) {
		return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->DeleteFile(hSession, pucFileName, uiNameLen);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_ImportKey(void* hSessionHandle,
	unsigned char* pucKey,
	unsigned int uiKeyLength,
	void** phKeyHandle)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (pucKey == NULL || uiKeyLength != SM4_KEY_SIZE) {
		return SDR_KEYERR;
	}
	if (phKeyHandle == NULL) {
		return SDR_OUTARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	SessionKey* hKey = NULL;
	rt = hSession->GetDevice()->ImportKey(hSession,pucKey, uiKeyLength, &hKey);
	if (rt != SDR_OK) {
		return rt;
	}
	hSession->AddSessionKey(hKey);
	*phKeyHandle = hKey;
	return SDR_OK;
}

int SDF_Import_ENVELOPEDKEYBLOB(void* hSessionHandle,
	unsigned int uiISKIndex,
	ENVELOPEDKEYBLOB* pucEnvelopedKeyBlob)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucEnvelopedKeyBlob == NULL) {
		return SDR_INARGERR;
	}
	if (pucEnvelopedKeyBlob->ulAsymmAlgID != SGD_SM2 && pucEnvelopedKeyBlob->ulAsymmAlgID != SGD_SM2_1 &&
		pucEnvelopedKeyBlob->ulAsymmAlgID != SGD_SM2_2 && pucEnvelopedKeyBlob->ulAsymmAlgID != SGD_SM2_3) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucEnvelopedKeyBlob->ulSymmAlgID != SGD_SM4_ECB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ImportEncryptKeyPair_ECC(hSession, uiISKIndex,
		pucEnvelopedKeyBlob->ulAsymmAlgID, pucEnvelopedKeyBlob->ulSymmAlgID,
		&pucEnvelopedKeyBlob->ECCCipherBlob, 
		pucEnvelopedKeyBlob->cbEncryptedPriKey, ECCref_MAX_LEN,
		&pucEnvelopedKeyBlob->PubKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_Generate_ENVELOPEDKEYBLOB(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	ENVELOPEDKEYBLOB* pucEnvelopedKeyBlob)
{
    if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 &&
		uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM3) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucEnvelopedKeyBlob == NULL) {
		return SDR_OUTARGERR;
	}
	pucEnvelopedKeyBlob->ulAsymmAlgID = (uiAlgID == SGD_SM2_1 || uiAlgID == SGD_SM2_2) ? SGD_SM2_3 : SGD_SM2;
	pucEnvelopedKeyBlob->ulSymmAlgID = SGD_SM4_ECB;
	ECCrefPrivateKey priKey = { 0 };
	int rt = SDF_GenerateKeyPair_ECC(hSessionHandle, uiAlgID, 256, &pucEnvelopedKeyBlob->PubKey, &priKey);
	if (rt) {
		return rt;
	}
	void* hKey = NULL;
	rt = SDF_GenerateKeyWithEPK_ECC(hSessionHandle, SM4_KEY_BITS, SGD_SM4_ECB, pucPublicKey,
		&pucEnvelopedKeyBlob->ECCCipherBlob, &hKey);
	if (rt) {
		return rt;
	}
	unsigned int len = sizeof(priKey.K);
	rt = SDF_Encrypt(hSessionHandle, hKey, pucEnvelopedKeyBlob->ulSymmAlgID, NULL, priKey.K, sizeof(priKey.K),
		pucEnvelopedKeyBlob->cbEncryptedPriKey, &len);
	SDF_DestroyKey(hSessionHandle, hKey);
	if (rt) {
		return rt;
	}
	return SDR_OK;
}

int SDF_Import_EnvelopedECCKey(void* hSessionHandle,
	unsigned int uiISKIndex,
	EnvelopedECCKey* pucEnvelopedEccKey)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucEnvelopedEccKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucEnvelopedEccKey->Version != 1) {
		//return SDR_INARGERR;
	}
	if (pucEnvelopedEccKey->ulSymmAlgID != SGD_SM4_ECB) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucEnvelopedEccKey->ulBits != 256) {
		//return SDR_INARGERR;
	}
	int rt = 0;
	Session* hSession = (Session*)hSessionHandle;
	rt = hSession->GetDevice()->ImportEncryptKeyPair_ECC(hSession, uiISKIndex,
		SGD_SM2, pucEnvelopedEccKey->ulSymmAlgID,
		&pucEnvelopedEccKey->ECCCipherBlob,
		pucEnvelopedEccKey->cbEncryptedPriKey, ECCref_MAX_LEN,
		&pucEnvelopedEccKey->PubKey);
	if (rt != SDR_OK) {
		return rt;
	}
	return SDR_OK;
}

int SDF_Generate_EnvelopedECCKey(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	EnvelopedECCKey* pucEnvelopedEccKey)
{
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 &&
		uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM3) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucEnvelopedEccKey == NULL) {
		return SDR_OUTARGERR;
	}
	pucEnvelopedEccKey->Version = 1;
	pucEnvelopedEccKey->ulSymmAlgID = SGD_SM4_ECB;
	pucEnvelopedEccKey->ulBits = 256;
	ECCrefPrivateKey priKey = { 0 };
	int rt = SDF_GenerateKeyPair_ECC(hSessionHandle, uiAlgID, 256, &pucEnvelopedEccKey->PubKey, &priKey);
	if (rt) {
		return rt;
	}
	void* hKey = NULL;
	rt = SDF_GenerateKeyWithEPK_ECC(hSessionHandle, SM4_KEY_BITS, SGD_SM4_ECB, pucPublicKey,
		&pucEnvelopedEccKey->ECCCipherBlob, &hKey);
	if (rt) {
		return rt;
	}
	unsigned int len = sizeof(priKey.K);
	rt = SDF_Encrypt(hSessionHandle, hKey, pucEnvelopedEccKey->ulSymmAlgID, NULL, priKey.K, sizeof(priKey.K),
		pucEnvelopedEccKey->cbEncryptedPriKey, &len);
	SDF_DestroyKey(hSessionHandle, hKey);
	if (rt) {
		return rt;
	}
	return SDR_OK;
}

/*
* 由于使用了der编码，我们借助tassl来处理
*/
#include "openssl/pem.h"
#include "openssl/sm2.h"
struct SM2_Enveloped_Key_st {
	X509_ALGOR* symAlgID;
	SM2_Ciphertext* symEncryptedKey;
	ASN1_BIT_STRING* Sm2PublicKey;
	ASN1_BIT_STRING* Sm2EncryptedPrivateKey;
};
int SDF_Import_SM2EnvelopedKey(void* hSessionHandle,
	unsigned int uiISKIndex,
	unsigned char* pucSm2EnvelopedKey, unsigned int uiSm2EnvelopedKeyLen)
{
	if (hSessionHandle == NULL) {
		return CMR_HANDLE_INVALID;
	}
	if (uiISKIndex == 0) {
		return SDR_INARGERR;
	}
	if (pucSm2EnvelopedKey == NULL || uiSm2EnvelopedKeyLen == 0) {
		return SDR_INARGERR;
	}
	SM2_Enveloped_Key* evp = d2i_SM2_Enveloped_Key(NULL, (const unsigned char**)&pucSm2EnvelopedKey, uiSm2EnvelopedKeyLen);
	if (evp == NULL) {
		return SDR_INARGERR;
	}
	int rt = 0;
	do {
		const ASN1_OBJECT* obj = NULL;
		X509_ALGOR_get0(&obj, NULL, NULL, evp->symAlgID);
		if (OBJ_obj2nid(obj) != NID_sm4_ecb) {
			//rt = SDR_KEYERR;
		}
		//对称密钥密文
		//unsigned char* p = NULL;
		const BIGNUM* c1x = NULL, *c1y = NULL;
		const ASN1_OCTET_STRING* c3 = NULL, * c2 = NULL;
		if(1!=SM2_Ciphertext_get0(evp->symEncryptedKey, &c1x, &c1y, &c3, &c2)){
			rt = SDR_KEYERR;
			break;
		}
		ECCCipher symmCipher = { 0 };
		BN_bn2binpad(c1x, symmCipher.x, sizeof(symmCipher.x));
		BN_bn2binpad(c1y, symmCipher.y, sizeof(symmCipher.y));
		if (ASN1_STRING_length(c3) != sizeof(symmCipher.M)) {
			rt = SDR_KEYERR;
			break;
		}
		memcpy(symmCipher.M, ASN1_STRING_get0_data(c3), ASN1_STRING_length(c3));
		if (ASN1_STRING_length(c2) > sizeof(symmCipher.C)) {
			rt = SDR_KEYERR;
			break;
		}
		memcpy(symmCipher.C, ASN1_STRING_get0_data(c2), ASN1_STRING_length(c2));
		symmCipher.L = ASN1_STRING_length(c2);
		//公钥
		ECCrefPublicKey pubKey = { 0 };
		pubKey.bits = 256;
		if (ASN1_STRING_length(evp->Sm2PublicKey) != 1 + 64) {//04||x||y
			rt = SDR_KEYERR;
			break;
		}
		memcpy(pubKey.x + sizeof(pubKey.x) - 32, ASN1_STRING_get0_data(evp->Sm2PublicKey) + 1, 32);
		memcpy(pubKey.y + sizeof(pubKey.y) - 32, ASN1_STRING_get0_data(evp->Sm2PublicKey) + 1 + 32, 32);
		//私钥密文
		if (ASN1_STRING_length(evp->Sm2EncryptedPrivateKey) < 32) {
			rt = SDR_KEYERR;
			break;
		}
		binary bSk(ASN1_STRING_get0_data(evp->Sm2EncryptedPrivateKey), ASN1_STRING_length(evp->Sm2EncryptedPrivateKey));
		//int rt = 0;
		Session* hSession = (Session*)hSessionHandle;
		rt = hSession->GetDevice()->ImportEncryptKeyPair_ECC(hSession, uiISKIndex,
			SGD_SM2, SGD_SM4_ECB,
			&symmCipher,
			(unsigned char*)bSk.data(), bSk.size(),
			&pubKey);
		if (rt != SDR_OK) {
			break;
		}
		rt = SDR_OK;
	} while (0);
	SM2_Enveloped_Key_free(evp);

	return rt;
}

int SDF_Generate_SM2EnvelopedKey(void* hSessionHandle,
	unsigned int uiAlgID,
	ECCrefPublicKey* pucPublicKey,
	unsigned char* pucSm2EnvelopedKey, unsigned int* puiSm2EnvelopedKeyLen)
{
	if (uiAlgID != SGD_SM2 && uiAlgID != SGD_SM2_1 &&
		uiAlgID != SGD_SM2_2 && uiAlgID != SGD_SM3) {
		return SDR_ALGMODNOTSUPPORT;
	}
	if (pucPublicKey == NULL) {
		return SDR_INARGERR;
	}
	if (pucSm2EnvelopedKey == NULL || puiSm2EnvelopedKeyLen == NULL) {
		return SDR_OUTARGERR;
	}
	ECCrefPublicKey pubKey = { 0 };
	ECCrefPrivateKey priKey = { 0 };
	int rt = SDF_GenerateKeyPair_ECC(hSessionHandle, uiAlgID, 256, &pubKey, &priKey);
	if (rt) {
		return rt;
	}
	ECCCipher symmCipher = { 0 };
	void* hKey = NULL;
	rt = SDF_GenerateKeyWithEPK_ECC(hSessionHandle, SM4_KEY_BITS, SGD_SM4_ECB, pucPublicKey,
		&symmCipher, &hKey);
	if (rt) {
		return rt;
	}
	unsigned char encPriKey[32] = { 0 };
	unsigned int encPriKeyLen = sizeof(encPriKey);
	rt = SDF_Encrypt(hSessionHandle, hKey, SGD_SM4_ECB, NULL, priKey.K + sizeof(priKey.K) - 32, 32,
		encPriKey, &encPriKeyLen);
	SDF_DestroyKey(hSessionHandle, hKey);
	if (rt) {
		return rt;
	}
	SM2_Enveloped_Key* evp = SM2_Enveloped_Key_new();
	if (evp == NULL) {
		return CMR_MALLOC;
	}
	rt = 0;
	evp->symAlgID = X509_ALGOR_new();
	X509_ALGOR_set0(evp->symAlgID, OBJ_nid2obj(NID_sm4_ecb), V_ASN1_NULL, NULL);
		
	evp->symEncryptedKey = SM2_Ciphertext_new();
	BIGNUM* c1x = BN_bin2bn(symmCipher.x, sizeof(symmCipher.x), NULL);
	BIGNUM* c1y = BN_bin2bn(symmCipher.y, sizeof(symmCipher.y), NULL);
	ASN1_OCTET_STRING* c3 = ASN1_OCTET_STRING_new();
	ASN1_OCTET_STRING_set(c3, symmCipher.M, 32);
	ASN1_OCTET_STRING* c2 = ASN1_OCTET_STRING_new();
	ASN1_OCTET_STRING_set(c2, symmCipher.C, symmCipher.L);
	SM2_Ciphertext_set0(evp->symEncryptedKey, c1x, c1y, c3, c2);

	evp->Sm2PublicKey = ASN1_BIT_STRING_new();
	binary pk(1, (unsigned char)0x04);
	pk.append(pubKey.x + sizeof(pubKey.x) - 32, 32);
	pk.append(pubKey.y + sizeof(pubKey.y) - 32, 32);
	ASN1_BIT_STRING_set(evp->Sm2PublicKey, (unsigned char*)pk.data(), pk.size());

	evp->Sm2EncryptedPrivateKey = ASN1_BIT_STRING_new();
	ASN1_BIT_STRING_set(evp->Sm2EncryptedPrivateKey, encPriKey, encPriKeyLen);

	*puiSm2EnvelopedKeyLen = i2d_SM2_Enveloped_Key(evp, &pucSm2EnvelopedKey);
	SM2_Enveloped_Key_free(evp);

	return SDR_OK;
}

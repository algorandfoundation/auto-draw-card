import { Config } from '@algorandfoundation/algokit-utils'
import { algorandFixture } from '@algorandfoundation/algokit-utils/testing'
import { AlgoAmount } from '@algorandfoundation/algokit-utils/types/amount'
import { falcon1024 } from '@algorandfoundation/falcon-wasm'
import algosdk from 'algosdk'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { beforeAll, describe, expect, test } from 'vitest'
import { KillswitchClient } from '../artifacts/killswitch/KillswitchClient'
import { MainClient } from '../artifacts/main/MainClient'
import { deploy as deployKillswitch } from '../killswitch/deploy-config'
import { deploy as deployMain } from './deploy-config'

const testDir = dirname(fileURLToPath(import.meta.url))

type FalconAccount = ReturnType<typeof algosdk.addressWithSignersFromRawFalcon1024Signer>

/**
 * A native Falcon-1024 account: the address is derived from the post-quantum public key, and
 * every signature it produces (transactions and lsig delegations alike) is a `pqsig` carrying the
 * scheme, salt and public key. There is no ed25519 key anywhere in it.
 */
function generateFalconAccount(): FalconAccount {
  const { publicKey, privateKey } = falcon1024.generateKey()
  return algosdk.addressWithSignersFromRawFalcon1024Signer({
    falcon1024PublicKey: publicKey,
    falcon1024Signer: async (bytes) => falcon1024.signCompressed(privateKey, bytes),
  })
}

const fixture = algorandFixture({ testAccountFunding: AlgoAmount.MicroAlgos(0) })

/**
 * The AutoDraw flow end to end for a holder whose wallet is a native Falcon-1024 account rather
 * than ed25519: asset opt-in, Killswitch enable/kill, the delegated AutoDraw lsig signed with a PQ
 * signature, and the [axfer, authorize, cardDebit] group itself. Runs against its own Main and
 * Killswitch deployment so it is independent of the main suite's state.
 */
describe('AutoDraw from a Falcon-1024 account', () => {
  let appClient: MainClient
  let ksClient: KillswitchClient

  let owner: algosdk.Account & algosdk.Address
  let circle: algosdk.Account & algosdk.Address
  let omnibus: algosdk.Account & algosdk.Address
  let withdrawOperator: algosdk.Account & algosdk.Address
  let falconUser: FalconAccount

  let fakeUSDC: bigint
  let card: string
  let program: Uint8Array
  let autoDrawLsig: algosdk.LogicSigAccount

  const FALCON_FUNDING = 100_000_000n
  const DEBIT_AMOUNT = 5_000_000n

  // Fees are charged by usage, and verifying a Falcon-1024 signature costs more than an ed25519
  // one: a transaction authorized by a PQ signature uses 3 base-fee units instead of 1, so it
  // carries a 2_000 µA surcharge on top of the usual minimum. That applies equally to a txn the
  // Falcon account signs directly and to one authorized by its PQ-delegated lsig.
  const PQ_SURCHARGE = 2_000
  const fee = (microAlgos: number) => AlgoAmount.MicroAlgos(microAlgos)

  async function assetBalance(address: string | algosdk.Address): Promise<bigint> {
    const info = await fixture.context.algorand.asset.getAccountInformation(address, fakeUSDC)
    return info.balance
  }

  /** Build the [axfer, Killswitch.authorize, Main.cardDebit] AutoDraw group for the Falcon holder. */
  async function autoDrawGroup(lsig: algosdk.LogicSigAccount, ref: string) {
    const { algorand } = fixture.context

    const nonce = (await appClient.send.getNextCardNonce({ args: { card } })).return!
    const suggestedParams = await algorand.client.algod.getTransactionParams().do()
    const axferTxn = algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({
      sender: falconUser.address,
      receiver: card,
      assetIndex: fakeUSDC,
      amount: DEBIT_AMOUNT,
      suggestedParams: { ...suggestedParams, flatFee: true, fee: 0 },
    })

    const composer = algorand.newGroup()
    composer.addTransaction(axferTxn, algosdk.makeLogicSigAccountTransactionSigner(lsig))
    composer.addAppCallMethodCall(
      await ksClient.params.authorize({
        args: { account: falconUser.address.toString(), asset: fakeUSDC },
        staticFee: AlgoAmount.MicroAlgos(1_000),
      }),
    )
    composer.addAppCallMethodCall(
      await appClient.params.cardDebit({
        args: {
          card,
          asset: fakeUSDC,
          amount: DEBIT_AMOUNT,
          cardOwner: falconUser.address.toString(),
          nonce,
          ref,
        },
        sender: withdrawOperator.addr,
        // The usual cardDebit fee plus the PQ surcharge for the lsig axfer, which must carry a
        // zero fee of its own and so has its usage covered here through fee pooling.
        staticFee: fee(3_000 + PQ_SURCHARGE),
      }),
    )
    return composer
  }

  beforeAll(async () => {
    await fixture.newScope()
    Config.configure({ populateAppCallResources: true })
    const { algorand, generateAccount } = fixture.context

    ;[owner, circle, omnibus, withdrawOperator] = await Promise.all([
      generateAccount({ initialFunds: AlgoAmount.Algos(100) }),
      generateAccount({ initialFunds: AlgoAmount.Algos(10) }),
      generateAccount({ initialFunds: AlgoAmount.Algos(10) }),
      generateAccount({ initialFunds: AlgoAmount.Algos(10) }),
    ])

    // The Falcon account is funded by a plain payment; from here on algokit signs anything it
    // sends with the PQ transaction signer.
    falconUser = generateFalconAccount()
    algorand.account.setSigner(falconUser.address, falconUser.txnSigner)
    await algorand.send.payment({ sender: owner.addr, receiver: falconUser.address, amount: AlgoAmount.Algos(10) })

    const created = await algorand.send.assetCreate({
      sender: circle.addr,
      assetName: 'FakeUSDC',
      unitName: 'FUSDC',
      total: 2n ** 64n - 1n,
      decimals: 6,
      manager: circle.addr,
      reserve: circle.addr,
      freeze: circle.addr,
    })
    fakeUSDC = created.assetId

    await algorand.send.assetOptIn({ sender: omnibus.addr, assetId: fakeUSDC })

    appClient = await deployMain({
      algorand,
      deployer: owner.addr,
      owner: owner.addr.toString(),
      omnibus: omnibus.addr.toString(),
      fundAmount: AlgoAmount.MicroAlgos(10_000_000),
    })
    ksClient = await deployKillswitch({
      algorand,
      deployer: owner.addr,
      owner: owner.addr.toString(),
      mainAppId: appClient.appId,
      fundAmount: AlgoAmount.MicroAlgos(200_000),
    })

    await appClient.send.setPartnerAddress({ args: { newPartnerAddress: owner.addr.toString() } })
    await appClient.send.setKillswitchApp({ args: { newKillswitchApp: ksClient.appId } })
    await appClient.send.addWithdrawOperator({ args: { operator: withdrawOperator.addr.toString() } })
  })

  /**
   * Sanity check that this really is a native PQ account: the address is the one derived from the
   * Falcon public key, and a transaction it signs carries a `pqsig` with no ed25519 `sig`.
   */
  test('Falcon account signs transactions with a native PQ signature', async () => {
    const { algorand } = fixture.context

    const txn = await algorand.createTransaction.payment({
      sender: falconUser.address,
      receiver: falconUser.address,
      amount: AlgoAmount.MicroAlgos(0),
    })
    const [encoded] = await falconUser.txnSigner([txn], [0])
    const stxn = algosdk.decodeSignedTransaction(encoded)

    expect(stxn.sig).toBeUndefined()
    expect(stxn.pqsig).toBeDefined()
    expect(algosdk.addressFromPQSig(stxn.pqsig!).toString()).toBe(falconUser.address.toString())
  })

  /**
   * The Falcon holder opts into FakeUSDC with a transaction it signs itself, then receives its
   * float. This is the first time the account authorizes anything on-chain, so it proves the
   * network accepts the PQ signature.
   */
  test('Falcon account opts into FakeUSDC and is funded', async () => {
    const { algorand } = fixture.context

    const optIn = await algorand.send.assetOptIn({
      sender: falconUser.address,
      assetId: fakeUSDC,
      staticFee: fee(1_000 + PQ_SURCHARGE),
    })
    expect(optIn.confirmation.poolError).toBe('')

    await algorand.send.assetTransfer({
      sender: circle.addr,
      receiver: falconUser.address,
      assetId: fakeUSDC,
      amount: FALCON_FUNDING,
    })
    expect(await assetBalance(falconUser.address)).toEqual(FALCON_FUNDING)
  })

  /** Partner issues a FakeUSDC card bound to the Falcon holder. */
  test('Partner creates a FakeUSDC card for the Falcon holder', async () => {
    const init = await appClient.send.cardInit({
      args: { asset: fakeUSDC },
      sender: owner.addr,
      staticFee: AlgoAmount.MicroAlgos(5_000),
    })
    card = init.return!

    const claim = await appClient.send.cardClaim({
      args: { cardOwner: falconUser.address.toString(), card },
      sender: owner.addr,
      staticFee: AlgoAmount.MicroAlgos(1_000),
    })
    expect(claim.return).toBe(card)

    const data = await appClient.send.getCardData({ args: { card } })
    expect(data.return?.owner).toBe(falconUser.address.toString())
  })

  /**
   * The opt-in to AutoDraw: the Falcon holder calls `Killswitch.enable` itself. `enable` keys the
   * switch off `Txn.sender` and checks card ownership, so this exercises both against a PQ sender.
   */
  test('Falcon holder enables the Killswitch delegation', async () => {
    const result = await ksClient.send.enable({
      args: { card, asset: fakeUSDC },
      sender: falconUser.address,
      staticFee: fee(1_000 + PQ_SURCHARGE),
    })
    expect(result.confirmation.poolError).toBe('')

    const authorized = await ksClient.send.authorize({
      args: { account: falconUser.address.toString(), asset: fakeUSDC },
      staticFee: AlgoAmount.MicroAlgos(1_000),
    })
    expect(authorized.confirmation.poolError).toBe('')
  })

  /**
   * The Falcon holder delegates the AutoDraw lsig. The delegation is a `pqsig` over the program,
   * and the delegating address the SDK derives from it is the holder's own.
   */
  test('Falcon holder signs the AutoDraw lsig delegation', async () => {
    const { algorand } = fixture.context
    const algod = algorand.client.algod

    const { genesisHash } = await algod.getTransactionParams().do()
    const teal = readFileSync(join(testDir, '../artifacts/auto_draw/AutoDraw.teal'), 'utf-8')
      .replace('TMPL_KILLSWITCH_APP', String(ksClient.appId))
      .replace('TMPL_MAIN_APP', String(appClient.appId))
      .replace('TMPL_GENESIS_HASH', `0x${Buffer.from(genesisHash!).toString('hex')}`)
    program = Buffer.from((await algod.compile(teal).do()).result, 'base64')

    autoDrawLsig = new algosdk.LogicSigAccount(program)
    await autoDrawLsig.signWithSigner(falconUser.delegatedLsigSigner)

    expect(autoDrawLsig.lsig.sig).toBeUndefined()
    expect(autoDrawLsig.lsig.pqsig).toBeDefined()
    expect(autoDrawLsig.address().toString()).toBe(falconUser.address.toString())
  })

  /**
   * The draw itself: the delegated lsig pulls FakeUSDC from the Falcon wallet into the
   * zero-balance card, Killswitch authorizes, and the operator debits the card in the same group.
   * The holder's wallet goes down by exactly the drawn amount and the card ends empty again.
   */
  test('AutoDraw group debits the card from the Falcon wallet', async () => {
    expect(await assetBalance(card)).toEqual(0n)
    const omnibusBefore = await assetBalance(omnibus.addr)

    const result = await (await autoDrawGroup(autoDrawLsig, 'Falcon AutoDraw REF-001')).send()
    expect(result.confirmations.every((c) => c.poolError === '')).toBe(true)

    expect(await assetBalance(falconUser.address)).toEqual(FALCON_FUNDING - DEBIT_AMOUNT)
    expect(await assetBalance(card)).toEqual(0n)
    expect(await assetBalance(omnibus.addr)).toEqual(omnibusBefore + DEBIT_AMOUNT)
    expect((await appClient.send.getCardData({ args: { card } })).return?.nonce).toEqual(1n)
  })

  /**
   * The delegation binds to the Falcon key that signed it. The same program delegated by a
   * different Falcon key derives a different address, so it cannot spend from the holder's
   * wallet even though every other part of the group is valid.
   */
  test('AutoDraw lsig delegated by a different Falcon key is rejected', async () => {
    const impostor = generateFalconAccount()
    const forged = new algosdk.LogicSigAccount(program)
    await forged.signWithSigner(impostor.delegatedLsigSigner)
    expect(forged.address().toString()).not.toBe(falconUser.address.toString())

    await expect((await autoDrawGroup(forged, 'Falcon AutoDraw REF-002')).send()).rejects.toThrow(
      `should have been authorized by ${falconUser.address.toString()}`,
    )
    expect(await assetBalance(falconUser.address)).toEqual(FALCON_FUNDING - DEBIT_AMOUNT)
  })

  /**
   * The Falcon holder kills the delegation with a PQ-signed `kill`, and the next draw is refused
   * at `authorize` with no funds moved. Re-enabling restores it.
   */
  test('Falcon holder kills the delegation and the draw is REFUSED', async () => {
    await ksClient.send.kill({
      args: { asset: fakeUSDC },
      sender: falconUser.address,
      staticFee: fee(1_000 + PQ_SURCHARGE),
    })

    await expect((await autoDrawGroup(autoDrawLsig, 'Falcon AutoDraw REF-003')).send()).rejects.toThrow('REFUSED')
    expect(await assetBalance(falconUser.address)).toEqual(FALCON_FUNDING - DEBIT_AMOUNT)

    await ksClient.send.enable({
      args: { card, asset: fakeUSDC },
      sender: falconUser.address,
      staticFee: fee(1_000 + PQ_SURCHARGE),
    })
    const result = await (await autoDrawGroup(autoDrawLsig, 'Falcon AutoDraw REF-004')).send()
    expect(result.confirmations.every((c) => c.poolError === '')).toBe(true)
    expect(await assetBalance(falconUser.address)).toEqual(FALCON_FUNDING - 2n * DEBIT_AMOUNT)
  })

  /**
   * The Falcon holder opts the card out of FakeUSDC, which revokes their delegation through
   * `killFor`, then Partner closes the card.
   */
  test('Falcon holder disables FakeUSDC, revoking the delegation, and the card closes', async () => {
    const disabled = await appClient.send.cardDisableAsset({
      args: { card, asset: fakeUSDC },
      sender: falconUser.address,
      staticFee: fee(4_000 + PQ_SURCHARGE),
    })
    expect(disabled.confirmation.poolError).toBe('')

    await expect(
      ksClient.send.authorize({ args: { account: falconUser.address.toString(), asset: fakeUSDC } }),
    ).rejects.toThrow('REFUSED')

    const closed = await appClient.send.cardClose({ args: { card }, staticFee: AlgoAmount.MicroAlgos(2_000) })
    expect(closed.confirmation.poolError).toBe('')
  })
})

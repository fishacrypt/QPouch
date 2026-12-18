// ethers v5 provider whose every request goes through the validating RPC client.
import { ethersLib } from './util.js';
import { rpc } from './rpc.js';

export function makeProvider(net) {
  const E = ethersLib();
  class QPouchProvider extends E.providers.StaticJsonRpcProvider {
    send(method, params) { return rpc(net, method, params); }
  }
  return new QPouchProvider(net.rpc, { chainId: net.chainId, name: 'chain-' + net.chainId });
}

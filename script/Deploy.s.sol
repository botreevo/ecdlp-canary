// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {EcdlpCanary} from "../src/EcdlpCanary.sol";

/// forge script script/Deploy.s.sol --rpc-url $RPC --broadcast --sig "run(address)" <multisig>
contract Deploy is Script {
    function run(address admin) external returns (EcdlpCanary canary) {
        bytes32 root = vm.parseJsonBytes32(vm.readFile("curves/curves.json"), ".merkleRoot");
        EcdlpCanary.Params memory p = EcdlpCanary.Params({
            minPrize: 0.01 ether,
            maxPrize: 1 ether,
            stake: 0.05 ether,
            minBits: 64,
            roundDuration: 7 days,
            revealWindow: 2 days,
            tipRate: uint64(0.001 ether) / 1 hours,
            maxTip: 0.005 ether
        });
        vm.broadcast();
        canary = new EcdlpCanary(admin, root, p);
    }
}

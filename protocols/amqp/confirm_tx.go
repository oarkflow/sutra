package amqp

import (
	"encoding/binary"
	"fmt"
)

// Publisher confirms (class 85) and transactions (class 90).

func (cs *connState) handleConfirm(ch *channelState, methodID uint16, args []byte) {
	if methodID != MethodConfirmSelect {
		cs.channelError(ch, ReplyNotImplemented, "confirm method not implemented", ClassConfirm, methodID)
		return
	}
	r := &argReader{b: args}
	nowait := r.bits(1)[0]
	if r.err != nil {
		cs.channelError(ch, ReplyFrameError, "malformed confirm.select", ClassConfirm, methodID)
		return
	}
	if ch.txMode {
		cs.channelError(ch, ReplyPreconditionFailed,
			"cannot enable publisher confirms on a transactional channel", ClassConfirm, methodID)
		return
	}
	if !ch.confirmMode {
		ch.confirmMode = true
		ch.nextConfirmSeq = 1
	}
	if !nowait {
		_ = cs.writeMethod(ch.id, ClassConfirm, MethodConfirmSelectOK, nil)
	}
}

func (cs *connState) handleTx(ch *channelState, methodID uint16, args []byte) {
	switch methodID {
	case MethodTxSelect:
		if ch.confirmMode {
			cs.channelError(ch, ReplyPreconditionFailed,
				"cannot enable transactions on a confirm channel", ClassTx, methodID)
			return
		}
		ch.txMode = true
		_ = cs.writeMethod(ch.id, ClassTx, MethodTxSelectOK, nil)
	case MethodTxCommit:
		if !ch.txMode {
			cs.channelError(ch, ReplyPreconditionFailed, "channel is not transactional", ClassTx, methodID)
			return
		}
		ops := ch.txOps
		ch.txOps = nil
		// Apply buffered publishes and acks/nacks in the order the
		// client issued them. Mandatory unroutable publishes are
		// returned during commit, before commit-ok.
		for _, op := range ops {
			switch op.kind {
			case "publish":
				routed, _ := cs.broker.route(op.msg)
				if routed == 0 && op.mandatory {
					retArgs := binary.BigEndian.AppendUint16(nil, ReplyNoRoute)
					retArgs = appendShortStr(retArgs, "NO_ROUTE")
					retArgs = appendShortStr(retArgs, op.msg.exchange)
					retArgs = appendShortStr(retArgs, op.msg.routingKey)
					_ = cs.write(append(EncodeMethodFrame(ch.id, ClassBasic, MethodBasicReturn, retArgs),
						contentFrames(ch.id, op.msg, cs.frameMax.Load())...))
				}
				cs.notify("messaging.publish", op.msg.exchange+"/"+op.msg.routingKey, op.msg.body,
					map[string]string{"exchange": op.msg.exchange, "routing_key": op.msg.routingKey,
						"channel": fmt.Sprint(ch.id), "routed_queues": fmt.Sprint(routed),
						"transactional": "true"})
			case "ack":
				cs.broker.ack(ch, op.tag, op.multiple)
			case "nack":
				cs.broker.nack(ch, op.tag, op.multiple, op.requeue)
			}
		}
		_ = cs.writeMethod(ch.id, ClassTx, MethodTxCommitOK, nil)
		cs.broker.pump()
	case MethodTxRollback:
		if !ch.txMode {
			cs.channelError(ch, ReplyPreconditionFailed, "channel is not transactional", ClassTx, methodID)
			return
		}
		ch.txOps = nil // publishes dropped; acked messages stay unacked
		_ = cs.writeMethod(ch.id, ClassTx, MethodTxRollbackOK, nil)
	default:
		cs.channelError(ch, ReplyNotImplemented, "tx method not implemented", ClassTx, methodID)
	}
}

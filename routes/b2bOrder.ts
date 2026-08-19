/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeInput (input: string): boolean {
  // Normalize potential unicode escapes (e.g. \u0063 or \u{63}) and hex escapes (e.g. \x63)
  let normalized = input.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
  normalized = normalized.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
  normalized = normalized.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))

  // Create a cleaned version removing spaces, quotes, backticks, pluses, parentheses, brackets, dots, commas, equals
  const cleaned = normalized.replace(/[\s'"`+\(\)\[\]\.\,=]/g, '')

  const dangerousPatterns = [
    /constructor/i,
    /prototype/i,
    /__proto__/i,
    /process/i,
    /global/i,
    /globalThis/i,
    /window/i,
    /require/i,
    /module/i,
    /child_process/i,
    /Function/i,
    /exec/i,
    /spawn/i,
    /Reflect/i,
    /Proxy/i,
    /getPrototypeOf/i,
    /getOwnProperty/i,
    /defineProperty/i,
    /defineProperties/i,
    /__defineGetter__/i,
    /__defineSetter__/i,
    /__lookupGetter__/i,
    /__lookupSetter__/i,
    /eval/i,
    /import/i,
    /Symbol/i,
    /concat/i,
    /keys/i,
    /values/i,
    /entries/i,
    /ownKeys/i,
    /callee/i,
    /caller/i,
    /fromCharCode/i,
    /fromCodePoint/i,
    /unescape/i,
    /decodeURI/i,
    /decodeURIComponent/i,
    /escape/i,
    /encodeURI/i,
    /encodeURIComponent/i,
    /atob/i,
    /btoa/i,
    /\$\{/
  ]

  for (const pattern of dangerousPatterns) {
    if (pattern.test(normalized) || pattern.test(cleaned)) {
      return false
    }
  }
  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        const orderLinesStr = typeof orderLinesData === 'string' ? orderLinesData : String(orderLinesData)
        if (!isSafeInput(orderLinesStr)) {
          throw new Error('Potential sandbox escape detected')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}

import express from "express"
import { createPlan, getMyPlans } from "../controllers/plan.controller.js"
import { protect } from "../middleware/auth.middleware.js"

const router = express.Router()

router.post("/", protect, createPlan)
router.get("/", protect, getMyPlans)

export default router

import { prisma } from "../utils/prisma.js"

export const createPlan = async (req, res) => {
  try {
    const { calories, goal, meals } = req.body

    const plan = await prisma.plan.create({
      data: {
        userId: req.user.id,
        calories,
        goal,
        meals
      }
    })

    res.status(201).json(plan)
  } catch {
    res.status(500).json({ message: "Error creating plan" })
  }
}

export const getMyPlans = async (req, res) => {
  try {
    const plans = await prisma.plan.findMany({
      where: { userId: req.user.id },
      orderBy: { createdAt: "desc" }
    })

    res.json(plans)
  } catch {
    res.status(500).json({ message: "Error fetching plans" })
  }
}
